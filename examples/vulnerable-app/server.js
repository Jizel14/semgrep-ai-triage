// Command injection in JavaScript: the query string reaches a shell.
const { exec } = require("child_process");

function lookup(req, res) {
  exec("nslookup " + req.query.domain, (err, stdout) => res.send(stdout));
}

module.exports = { lookup };
