const { Router } = require('express')
const jwt = require('jsonwebtoken')
const { query } = require('./database')

const router = Router()

router.get('/', async (req, res) => {
  const user = jwt.verify(req.headers.authorization, process.env.SESSION_KEY)
  res.json(await query('SELECT id, total, status FROM orders WHERE customer_id = ?', [user.id]))
})

module.exports = router
