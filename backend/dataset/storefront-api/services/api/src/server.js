const express = require('express')
const morgan = require('morgan')
const orders = require('./orders')
const products = require('./products')

const app = express()
app.use(morgan('combined'))
app.use(express.json())
app.use('/orders', orders)
app.use('/products', products)

app.listen(process.env.PORT || 3000)
module.exports = app
