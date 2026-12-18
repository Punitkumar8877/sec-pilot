// DELIBERATELY VULNERABLE demo
const express = require("express");
const { exec } = require("child_process");
const app = express();
app.get("/search", (req, res) => {
  db.query(`SELECT * FROM items WHERE name = '${req.query.q}'`);   // SQLi
  document.getElementById("out").innerHTML = req.query.q;         // XSS sink
  exec(`convert ${req.query.file} out.png`);                       // command injection
  res.redirect(req.query.next);                                    // open redirect
});
