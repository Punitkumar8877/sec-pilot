"""Safe practice target for the vulnerability scanner.

Starts FAKE services on 127.0.0.1 that only *pretend* to be old, vulnerable software
(they just send banners - there is nothing real to exploit). Perfect for learning
and for demoing SecPilot without touching any real system.

    python examples/vuln-lab.py
    python -m secpilot vulnscan 127.0.0.1 --ports 2222,2121,8080,33306,6379,9200,2375 --export reports/lab.html
"""

import asyncio
import json

HOST = "127.0.0.1"


async def ssh(r, w):
    w.write(b"SSH-2.0-OpenSSH_7.2p2 Ubuntu-4ubuntu2.8\r\n")
    await w.drain(); w.close()


async def ftp(r, w):
    w.write(b"220 (vsFTPd 2.3.4)\r\n")
    await w.drain()
    try:
        while line := await asyncio.wait_for(r.readline(), 10):
            cmd = line.decode(errors="replace").strip().upper()
            if cmd.startswith("USER"):
                w.write(b"331 Please specify the password.\r\n")
            elif cmd.startswith("PASS"):
                w.write(b"230 Login successful.\r\n")
            elif cmd.startswith("QUIT"):
                w.write(b"221 Goodbye.\r\n"); await w.drain(); break
            else:
                w.write(b"502 Command not implemented.\r\n")
            await w.drain()
    except Exception:
        pass
    w.close()


def http_handler(status_body, headers):
    async def handle(r, w):
        try:
            req = await asyncio.wait_for(r.read(2048), 5)
        except Exception:
            req = b""
        path = req.split(b" ")[1].decode() if req.count(b" ") >= 2 else "/"
        body = status_body(path).encode()
        head = "HTTP/1.1 200 OK\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
        head += f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
        w.write(head.encode() + (b"" if req.startswith(b"HEAD") else body))
        await w.drain(); w.close()
    return handle


async def mysql(r, w):
    ver = b"5.7.33-log\x00"
    payload = b"\x0a" + ver + b"\x08\x00\x00\x00" + b"abcdefgh\x00" + b"\xff\xf7\x21\x02\x00" + b"\x00" * 13
    w.write(len(payload).to_bytes(3, "little") + b"\x00" + payload)
    await w.drain(); await asyncio.sleep(0.5); w.close()


async def redis(r, w):
    try:
        while line := await asyncio.wait_for(r.readline(), 10):
            cmd = line.decode(errors="replace").strip().upper()
            if cmd == "PING":
                w.write(b"+PONG\r\n")
            elif cmd.startswith("INFO"):
                info = b"# Server\r\nredis_version:5.0.7\r\nredis_mode:standalone\r\n"
                w.write(b"$%d\r\n%s\r\n" % (len(info), info))
            else:
                w.write(b"-ERR unknown command\r\n")
            await w.drain()
    except Exception:
        pass
    w.close()


async def main():
    servers = {
        2222: ssh,
        2121: ftp,
        8080: http_handler(lambda p: "<h1>It works!</h1>", {"Server": "Apache/2.4.49 (Unix) OpenSSL/1.0.1e", "X-Powered-By": "PHP/7.4.3"}),
        33306: mysql,
        6379: redis,
        9200: http_handler(lambda p: json.dumps({"name": "node-1", "version": {"number": "6.8.0"}}), {"Content-Type": "application/json"}),
        2375: http_handler(lambda p: json.dumps({"Version": "19.03.0", "ApiVersion": "1.40"}), {"Content-Type": "application/json"}),
    }
    started = []
    for port, handler in servers.items():
        try:
            started.append(await asyncio.start_server(handler, HOST, port))
            print(f"  fake service listening on {HOST}:{port}")
        except OSError as e:
            print(f"  skip {port}: {e}")
    print("\nVulnerable LAB running (fake banners only). Scan it with:\n"
          "  python -m secpilot vulnscan 127.0.0.1 --ports 2222,2121,8080,33306,6379,9200,2375\n"
          "or open the dashboard:  python -m secpilot dashboard\nCtrl+C to stop.")
    await asyncio.gather(*(s.serve_forever() for s in started))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
