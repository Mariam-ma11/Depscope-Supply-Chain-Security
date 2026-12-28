const mysql = require('mysql2/promise')

const pool = mysql.createPool(process.env.DATABASE_URL)

exports.query = async (sql, values) => (await pool.query(sql, values))[0]
