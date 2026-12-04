/**
 * Express server
 */

import express from 'express'

const app = express()
const PORT = process.env.PORT || 3000

app.get('/', (req, res) => {
  res.send('Hello from Express!')
})

app.get('/api/*', (req, res) => {
  res.json({ path: req.path })
})

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`)
})

export default app
