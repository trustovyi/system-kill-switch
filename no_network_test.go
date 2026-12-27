package main

// Tests never touch the network adapters of the computer they run on.
func init() { cutOldFn = func() {} }
