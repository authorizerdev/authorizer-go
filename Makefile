# Authorizer Go SDK - Makefile
#
# Prerequisites for integration tests:
# 1. Start the authorizer server: make docker-up
# 2. Run tests: make test

# Docker image for authorizer server
AUTHORIZER_IMAGE := quay.io/authorizer/authorizer:2.5.0
AUTHORIZER_CONTAINER := authorizer-test

.PHONY: docker-up docker-down test

# Start authorizer in Docker for integration testing. gRPC listens on its own
# port (9091) and needs --grpc-insecure for plaintext local/CI testing.
docker-up:
	@if docker ps -q -f name=^/$(AUTHORIZER_CONTAINER)$$ | grep -q .; then \
		echo "Authorizer container already running"; \
	else \
		echo "Starting authorizer container..."; \
		docker run -d --rm \
			--name $(AUTHORIZER_CONTAINER) \
			-p 8080:8080 \
			-p 9091:9091 \
			$(AUTHORIZER_IMAGE) \
			--database-type=sqlite \
			--database-url=test.db \
			--url=http://localhost:8080 \
			--jwt-type=HS256 \
			--jwt-secret=test \
			--admin-secret=admin \
			--client-id=123456 \
			--client-secret=secret \
			--grpc-insecure=true \
			--disable-mfa \
			--enable-ciba \
			--rate-limit-rps=10000 \
			--rate-limit-burst=10000; \
		echo "Waiting for authorizer to be ready..."; \
		for i in $$(seq 1 30); do \
			curl -fsS http://localhost:8080/health >/dev/null 2>&1 && break || sleep 2; \
		done; \
		echo "Authorizer is running at http://localhost:8080 (gRPC :9091)"; \
	fi

# Stop the authorizer container
docker-down:
	@echo "Stopping authorizer container..."
	@docker stop $(AUTHORIZER_CONTAINER) 2>/dev/null || true

# Run integration tests - starts authorizer if needed, runs tests, then stops container
test: docker-up
	@echo "Running integration tests..."
	@go test -v ./test/ -count=1; \
	EXIT_CODE=$$?; \
	$(MAKE) docker-down; \
	exit $$EXIT_CODE

# Run tests only (assumes authorizer is already running - run 'make docker-up' first)
test-only:
	@echo "Running integration tests..."
	@go test -v ./test/ -count=1
