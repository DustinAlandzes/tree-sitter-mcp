const { exec } = require('child_process');
const express = require('express');
const app = express();

app.get('/ping', (req, res) => {
  const host = req.query.host;
  exec('ping -c 1 ' + host, (err, out) => res.send(out));
});

function render(el, html) {
  el.innerHTML = html;
}

function loader(name) {
  return eval(name);
}
