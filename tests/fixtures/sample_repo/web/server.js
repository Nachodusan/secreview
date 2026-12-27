const express = require("express");
const { exec } = require("child_process");
const { buildGreeting } = require("./greet");

const app = express();

function runTool(name) {
  exec("tool --name " + name, (err, stdout) => console.log(stdout));
}

app.get("/tool/:name", (req, res) => {
  const name = req.params.name;
  runTool(name);
  res.send(buildGreeting(req.query.who));
});

app.listen(3000);
