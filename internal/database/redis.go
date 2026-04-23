package database

import (
	"context"
	"log"

	"github.com/alicebob/miniredis/v2"
	"github.com/redis/go-redis/v9"
)

var RDB *redis.Client
var ctx = context.Background()

// InitRedis initializes an in-memory Redis server (Miniredis) 
// and connects the official go-redis client to it.
func InitRedis() {
	// 1. Start the embedded Redis server
	mr, err := miniredis.Run()
	if err != nil {
		log.Fatalf("Failed to start miniredis: %v", err)
	}

	// 2. Connect the client to it
	RDB = redis.NewClient(&redis.Options{
		Addr: mr.Addr(),
	})

	// 3. Test the connection
	if err := RDB.Ping(ctx).Err(); err != nil {
		log.Fatalf("Could not connect to Redis: %v", err)
	}

	log.Printf("Embedded Redis started at %s", mr.Addr())
}
