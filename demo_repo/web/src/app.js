const express = require('express');
const _ = require('lodash');
const app = express();

app.get('/profile', (req, res) => {
  const name = req.query.name;
  res.send('<div>Welcome ' + name + '</div>');
});

app.post('/settings', (req, res) => {
  const merged = _.merge({}, req.body);
  db.query("UPDATE settings SET data = '" + JSON.stringify(merged) + "' WHERE uid = " + req.query.uid);
  res.json(merged);
});
