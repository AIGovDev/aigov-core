// A local fixture that does nothing except keep the container running.
package main

import "time"

func main() {
	for {
		time.Sleep(time.Minute)
	}
}
