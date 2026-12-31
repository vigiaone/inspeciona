//go:build race

package main

// raceSlow: the race detector makes the same work several times slower, and more on a busy runner.
const raceSlow = 4
