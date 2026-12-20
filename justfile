set positional-arguments

build:
    cargo build --release --workspace

run *args:
    cargo build -q --workspace
    ./target/debug/oksudo "$@"
