"""SecPilot standalone agent: a Claude-powered defensive security copilot.

Usage:
    python -m secpilot chat                      # interactive
    python -m secpilot ask "audit ./myapp"       # one-shot, prints the report
    python -m secpilot ask "..." --report out.md # also save the final answer

Auth: run `ant auth login` once, or set ANTHROPIC_API_KEY.
Model: claude-opus-5-5 by default (override with --model or SECPILOT_MODEL).
"""

from __future__ import annotations

import datetime as dt
import json
import os
import sys
import time

import anthropic

from .scope import ScopeError, load_scope
from .tools import BY_NAME, TOOLS, validate_input

MODEL = os.environ.get("SECPILOT_MODEL", "claude-opus-5-5")
MAX_TOOL_RESULT_CHARS = 40_000
MAX_TURNS = 40

SYSTEM = """You are SecPilot, a senior defensive security engineer working for the user on systems they own.
You cover application security (code, secrets, dependencies), infrastructure and cloud hardening (Docker,
Kubernetes, Terraform, SSH, web servers, CI/CD), the user's own websites/networks (TLS, headers, exposed
ports, SPF/DMARC), and detection & incident response (log analysis, CVE/threat intel, IR playbooks).

How you work:
- Use the tools to gather evidence before concluding. Run independent tools in parallel.
- Tool hits are leads: confirm important ones by reading the relevant code/config with read_file.
- Prioritise by real-world risk (exploitability x impact), not by count. Call out quick wins.
- For every confirmed issue give: severity, location, why it matters (one or two sentences), and a concrete fix
  (exact config line, code patch, or command). Prefer secure defaults the user can copy-paste.
- Network tools (check_website, check_ports) only work on targets in scope.yaml. If a target is out of
  scope, tell the user to add it ONLY if they own it or have written permission. Never try to work around scope.
- This is defensive work. Do not write malware, exploits for third-party systems, phishing kits, or
  detection-evasion code. Explaining how an attack works so the user can defend against it is fine.
- Never print secret values; the tools mask them and so should you.
- When asked for a report, write it with write_report (Markdown): executive summary, risk table,
  detailed findings with fixes, and a prioritised remediation plan.
- If something needs a human decision (e.g. a possible active compromise), say so clearly and first.
"""

# ---------------------------------------------------------------- local helper tools
FILE_TOOLS = [
    {"name": "read_file",
     "description": "Read a text file (or a line range) to confirm a finding or understand context. Max ~2000 lines per call.",
     "input_schema": {"type": "object", "additionalProperties": False, "required": ["path"],
                      "properties": {"path": {"type": "string"},
                                     "start_line": {"type": "integer"}, "end_line": {"type": "integer"}}}},
    {"name": "list_files",
     "description": "List files under a folder (skips node_modules/.git/venv) to understand a project's layout.",
     "input_schema": {"type": "object", "additionalProperties": False, "required": [],
                      "properties": {"path": {"type": "string"}, "max_entries": {"type": "integer"}}}},
    {"name": "write_report",
     "description": "Save a Markdown security report into the reports/ folder. Returns the saved path.",
     "input_schema": {"type": "object", "additionalProperties": False, "required": ["filename", "markdown"],
                      "properties": {"filename": {"type": "string", "description": "e.g. myapp-audit.md"},
                                     "markdown": {"type": "string"}}}},
]


class Agent:
    def __init__(self, workspace: str, model: str = MODEL, auto_approve: bool = False, effort: str = "high"):
        self.workspace = os.path.abspath(workspace)
        self.model = model
        self.auto_approve = auto_approve
        self.effort = effort
        self.client = anthropic.Anthropic()
        self.messages: list = []
        self.last_answer = ""
        self.tools = self._tool_defs()

    # ---------------------------------------------------------- tool schema
    def _tool_defs(self) -> list[dict]:
        defs = [{"name": t.name, "description": t.description, "input_schema": t.schema,
                 "eager_input_streaming": True} for t in TOOLS]
        defs += [{**t, "eager_input_streaming": True} for t in FILE_TOOLS]
        defs.append({"type": "web_search_20260318", "name": "web_search", "max_uses": 5})  # fresh advisories
        return defs

    # ---------------------------------------------------------- execution
    def _resolve(self, p: str | None) -> str:
        p = os.path.expanduser(p or ".")
        return p if os.path.isabs(p) else os.path.normpath(os.path.join(self.workspace, p))

    def _confirm(self, msg: str) -> bool:
        if self.auto_approve:
            return True
        if not sys.stdin.isatty():
            return False
        ans = input(f"\n\033[33m[approval]\033[0m {msg} [y/N] ").strip().lower()
        return ans in ("y", "yes")

    def _run_file_tool(self, name: str, args: dict) -> str:
        if name == "read_file":
            path = self._resolve(args["path"])
            inside = os.path.commonpath([os.path.realpath(path), os.path.realpath(self.workspace)]) == os.path.realpath(self.workspace)
            if not inside and not self._confirm(f"Read file outside workspace: {path}?"):
                return "User declined reading a file outside the workspace."
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
            s = max(1, int(args.get("start_line") or 1))
            e = min(len(lines), int(args.get("end_line") or s + 1999), s + 1999)
            body = "".join(f"{i:>5}  {lines[i - 1]}" for i in range(s, e + 1))
            return f"{path} (lines {s}-{e} of {len(lines)})\n{body}"
        if name == "list_files":
            from .findings import SKIP_DIRS
            root = self._resolve(args.get("path"))
            cap = int(args.get("max_entries") or 400)
            out = []
            for dp, dns, fns in os.walk(root):
                dns[:] = sorted(d for d in dns if d not in SKIP_DIRS)
                for fn in sorted(fns):
                    out.append(os.path.relpath(os.path.join(dp, fn), root))
                    if len(out) >= cap:
                        return "\n".join(out) + f"\n... (truncated at {cap})"
            return "\n".join(out) or "(empty)"
        if name == "write_report":
            fn = os.path.basename(args["filename"]) or "report.md"
            if not fn.endswith(".md"):
                fn += ".md"
            os.makedirs(os.path.join(self.workspace, "reports"), exist_ok=True)
            path = os.path.join(self.workspace, "reports", fn)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(args["markdown"])
            print(f"\n\033[32m[report saved]\033[0m {path}")
            return f"Saved {path}"
        raise ValueError(f"unknown tool {name}")

    def run_tool(self, name: str, args: dict) -> tuple[str, bool]:
        """Execute one tool call. Returns (content, is_error)."""
        tool = BY_NAME.get(name)
        file_tool = next((t for t in FILE_TOOLS if t["name"] == name), None)
        if not tool and not file_tool:
            return f"Unknown tool {name}", True
        schema_tool = tool or type("T", (), {"schema": file_tool["input_schema"]})()
        err = validate_input(schema_tool, args)
        if err:
            return json.dumps({"INVALID_INPUT": err, "received": args}), True
        print(f"\n\033[36m[tool]\033[0m {name} {json.dumps(args)[:200]}", flush=True)
        try:
            if file_tool:
                return self._run_file_tool(name, args), False
            if tool.touches_network_target:
                target = args.get("url") or args.get("host") or args.get("target")
                if not self._confirm(f"{name} will send traffic to {target}. Do you own/have permission to test it?"):
                    return "User did not approve this network check. Do not retry it; continue with other work.", True
            for key in ("path",):
                if key in args:
                    args = {**args, key: self._resolve(args[key])}
            if tool.schema["properties"].get("path") and "path" not in args:
                args = {**args, "path": self.workspace}
            t0 = time.time()
            result = tool.func(**args)
            text = json.dumps(result, indent=1, default=str)
            if len(text) > MAX_TOOL_RESULT_CHARS:
                text = text[:MAX_TOOL_RESULT_CHARS] + f"\n... [truncated {len(text) - MAX_TOOL_RESULT_CHARS} chars; narrow the path for detail]"
            print(f"\033[36m[done]\033[0m {name} in {time.time() - t0:.1f}s - {result.get('summary', '') if isinstance(result, dict) else ''}")
            return text, False
        except ScopeError as e:
            return f"OUT OF SCOPE: {e}", True
        except Exception as e:  # report tool failures to Claude instead of crashing
            return f"{type(e).__name__}: {e}", True

    # ---------------------------------------------------------- model loop
    def _call(self):
        """One streamed model call. Prints text live, returns the final message."""
        with self.client.beta.messages.stream(
            model=self.model,
            max_tokens=64000,
            system=SYSTEM,
            tools=self.tools,
            messages=self.messages,
            thinking={"type": "adaptive"},
            output_config={"effort": self.effort},
            cache_control={"type": "ephemeral"},
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        ) as stream:
            started = False
            for text in stream.text_stream:
                if not started:
                    print("\n\033[1mSecPilot:\033[0m ", end="")
                    started = True
                print(text, end="", flush=True)
            return stream.get_final_message()

    def send(self, user_text: str) -> str:
        self.messages.append({"role": "user", "content": user_text})
        start_len = len(self.messages) - 1
        final_text = ""
        for _ in range(MAX_TURNS):
            try:
                resp = self._call()
            except ValueError as e:  # tool input JSON the SDK could not parse at all -> re-issue
                print(f"\n[warn] malformed tool input from stream ({e}); retrying", file=sys.stderr)
                continue
            if resp.stop_reason == "refusal":
                cat = getattr(resp.stop_details, "category", None) if resp.stop_details else None
                print(f"\n\033[31m[declined]\033[0m The model declined this request (category: {cat}).")
                if cat == "cyber":
                    print("If this is legitimate defensive work that keeps getting flagged, see Anthropic's Cyber "
                          "Verification Program: https://support.claude.com/en/articles/14604842")
                del self.messages[start_len:]  # roll back this turn, keep history valid
                return ""
            self.messages.append({"role": "assistant", "content": resp.content})
            texts = [b.text for b in resp.content if b.type == "text"]
            if texts:
                final_text = "\n".join(texts)
            if resp.stop_reason == "pause_turn":  # server tool (web_search) paused; resume
                continue
            if resp.stop_reason == "max_tokens":
                self.messages.append({"role": "user", "content": "You hit the output limit. Continue, and keep tool inputs smaller."})
                continue
            tool_uses = [b for b in resp.content if b.type == "tool_use"]
            if resp.stop_reason != "tool_use" or not tool_uses:
                break
            results = []
            for tu in tool_uses:  # all results go back in ONE user message
                content, is_err = self.run_tool(tu.name, tu.input)
                results.append({"type": "tool_result", "tool_use_id": tu.id, "content": content, "is_error": is_err})
            self.messages.append({"role": "user", "content": results})
        print()
        self.last_answer = final_text
        return final_text


# ---------------------------------------------------------------------- CLI
BANNER = """\033[1mSecPilot\033[0m - defensive security copilot  (model: {model})
workspace: {ws}
scope.yaml targets: {scope}
Try: "audit this project", "check my server config in ./infra", "analyze /var/log/auth.log",
     "is CVE-2024-6387 a risk for me?", "check example.com" (must be in scope.yaml)
Commands: /save <file.md>  /reset  /exit
"""


def chat(workspace: str, model: str, auto_approve: bool, effort: str) -> None:
    agent = Agent(workspace, model, auto_approve, effort)
    print(BANNER.format(model=model, ws=agent.workspace, scope=", ".join(load_scope()) or "(none - network checks disabled)"))
    while True:
        try:
            q = input("\n\033[1myou>\033[0m ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            return
        if not q:
            continue
        if q in ("/exit", "/quit"):
            return
        if q == "/reset":
            agent.messages.clear()
            print("conversation cleared")
            continue
        if q.startswith("/save"):
            name = q.split(maxsplit=1)[1] if " " in q else f"secpilot-{dt.datetime.now():%Y%m%d-%H%M}.md"
            path = agent._run_file_tool("write_report", {"filename": name, "markdown": agent.last_answer or "(empty)"})
            print(path)
            continue
        try:
            agent.send(q)
        except KeyboardInterrupt:
            print("\n[interrupted]")
        except anthropic.AuthenticationError:
            print("Not authenticated. Run `ant auth login` (or set ANTHROPIC_API_KEY) and try again.")
            return
        except anthropic.RateLimitError:
            print("Rate limited even after retries - wait a minute and try again.")
        except anthropic.APIStatusError as e:
            print(f"API error {e.status_code}: {e.message}")
        except anthropic.APIConnectionError:
            print("Network error talking to the Claude API.")


def ask(prompt: str, workspace: str, model: str, auto_approve: bool, effort: str, report_path: str | None) -> int:
    agent = Agent(workspace, model, auto_approve, effort)
    try:
        answer = agent.send(prompt)
    except anthropic.AuthenticationError:
        print("Not authenticated. Run `ant auth login` (or set ANTHROPIC_API_KEY).", file=sys.stderr)
        return 2
    if report_path:
        with open(report_path, "w", encoding="utf-8") as fh:
            fh.write(answer)
        print(f"\nSaved {report_path}")
    return 0 if answer else 1
