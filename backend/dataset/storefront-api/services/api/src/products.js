const { Router } = require('express')
const _ = require('lodash')
const { query } = require('./database')

const router = Router()

router.get('/', async (req, res) => {
  const rows = await query('SELECT id, name, price FROM products WHERE active = 1')
  res.json(_.sortBy(rows, 'price'))
})

module.exports = router
