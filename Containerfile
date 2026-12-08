# TorrentUI Containerfile
# Multi-stage build using UBI Red Hat minimal image

# Stage 1: Build stage
FROM registry.access.redhat.com/ubi9/go-toolset:1.24 AS builder

# Set working directory
WORKDIR /workspace

# Copy go mod files
COPY go.mod go.sum ./

# Download dependencies
RUN go mod download

# Copy source code
COPY . .

# Build the application
RUN CGO_ENABLED=0 go build \
    -ldflags='-w -s -extldflags "-static"' \
    -a -installsuffix cgo \
    -o /tmp/torrentui .

# Stage 2: Runtime stage
FROM registry.access.redhat.com/ubi9/ubi-minimal

# Install necessary packages (refresh base packages on every build)
RUN microdnf -y update --refresh && \
    microdnf -y install ca-certificates tzdata wget && \
    microdnf clean all && \
    rm -rf /var/cache/yum /var/cache/dnf

# Create non-root user
RUN adduser --uid 1001 --gid 0 --home-dir /app --create-home torrentui

# Set working directory
WORKDIR /app

# Copy binary from builder stage
COPY --from=builder /tmp/torrentui /app/torrentui

# Copy static files
COPY --from=builder /workspace/static /app/static

# Create necessary directories
RUN mkdir -p /app/downloads /app/data /app/logs && \
    chown -R torrentui:0 /app && \
    chmod -R 777 /app

# Set environment variables
ENV TORRENTUI_LISTEN_ADDR=:8080 \
    DOWNLOAD_DIR=/app/downloads \
    DATA_DIR=/app/data \
    TORRENTUI_MAX_UPLOAD_RATE_KBPS=0 \
    TORRENTUI_MAX_DOWNLOAD_RATE_KBPS=0

# Expose port (8080 for web UI)
# Note: Torrent port is dynamic by default (set TORRENT_LISTEN_PORT if needed)
EXPOSE 8080

# Switch to non-root user
USER 1001

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD wget --no-verbose --tries=1 --spider http://localhost:8080/api/health || exit 1

# Run the application
CMD ["/app/torrentui"]
