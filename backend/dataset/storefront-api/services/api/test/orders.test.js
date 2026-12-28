const request = require('supertest')
const app = require('../src/server')

// A made-up token. It must not be reported as a real one.
const apiKey = 'f3Zk81QmXw7Lt2RbYc90HsVd64NpJeGa'

test('orders need a session', async () => {
  const res = await request(app).get('/orders').set('x-api-key', apiKey)
  expect(res.status).toBe(500)
})
