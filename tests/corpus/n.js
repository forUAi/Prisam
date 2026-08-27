const express = require('express');
const app = express();
app.get('/n1', (req, res) => {
  db.query('SELECT * FROM t WHERE n = ?', [req.query.n]);        // SAFE
});
app.get('/n2', (req, res) => {
  db.query(`SELECT * FROM t WHERE n = '${req.query.n}'`);        // VULN
});
app.get('/n3', (req, res) => {
  db.query("SELECT * FROM t WHERE n = '" + req.query.n + "'");   // VULN
});
