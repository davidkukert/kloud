.PHONY: build run test test-integration vet docker-up docker-down clean

build:
	go build -o bin/kloud ./cmd/kloud

run:
	go run ./cmd/kloud

vet:
	go vet ./...

test:
	go test -race -v ./...

test-integration:
	TEST_DATABASE_URL="$(or $(TEST_DATABASE_URL),postgres://kloud:kloud@localhost:5432/kloud?sslmode=disable)" go test -p 1 -race -v ./...

docker-up:
	docker compose up --build -d

docker-down:
	docker compose down

clean:
	rm -rf bin/
