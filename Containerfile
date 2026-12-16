ARG DHI_IMAGE_PREFIX=dhi.io

FROM ${DHI_IMAGE_PREFIX}/golang:1.27-debian13-dev AS builder

WORKDIR /src

# Copy module definition and source code (all non-test .go files; tests are
# excluded by .dockerignore)
COPY oa-scanner/go.mod ./
COPY oa-scanner/*.go ./

# Generate go.sum and download verified dependencies inside the build container
RUN go mod tidy && \
    go mod verify

# Compile a stripped, static Linux binary for the distroless runtime
RUN CGO_ENABLED=0 GOOS=linux go build \
    -trimpath \
    -ldflags="-s -w" \
    -o /out/oa-scanner \
    .

# ------------------------------------------------------------------------------
# Stage 2: Runtime Stage (Docker Hardened Distroless Static Image)
# ------------------------------------------------------------------------------
FROM ${DHI_IMAGE_PREFIX}/static:20250419-debian13 AS runtime

# Copy the compiled binary from the builder stage
COPY --from=builder /out/oa-scanner /oa-scanner

# DHI runtime images default to a non-root user (UID 65532) and have no shell
USER 65532:65532

# Default webhook listener port (must be >= 1024 for non-root execution)
EXPOSE 9090

ENTRYPOINT ["/oa-scanner"]