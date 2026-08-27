const express = require('express');
const { exec } = require('child_process');
const router = express.Router();

router.get('/user/:id', async (req, res) => {
  const rows = await knex.raw(`SELECT * FROM users WHERE id = ${req.params.id}`);
  res.json(rows);
});

router.post('/render', (req, res) => {
  res.send('<div>' + req.body.html + '</div>');
});

router.get('/archive', (req, res) => {
  exec('tar -czf out.tgz ' + req.query.dir, (e, so) => res.send(so));
});

router.post('/merge', (req, res) => {
  const cfg = Object.assign({}, defaults, req.body);
  res.json(cfg);
});

module.exports = router;
