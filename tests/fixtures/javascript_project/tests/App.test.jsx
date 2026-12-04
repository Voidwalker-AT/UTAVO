/**
 * Tests for App component
 */

import { describe, it, expect } from 'vitest'
import { render, screen } from '@testing-library/react'
import App from '../src/App'

describe('App component', () => {
  it('renders the app', () => {
    render(<App />)
    expect(screen.getByText('Sample React App')).toBeInTheDocument()
  })

  it('shows count', () => {
    render(<App />)
    expect(screen.getByText('Count: 0')).toBeInTheDocument()
  })
})
