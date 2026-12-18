package main

import (
	"log"

	"lite-mail-mcp/internal/bridge"
)

func main() {
	if err := bridge.Run(); err != nil {
		log.Fatal(err)
	}
}
