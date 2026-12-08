# Design Document

*Due in the `demo-3` branch; updated for `demo-3` and `final-demo`.*

**The TA will run this document.** If they cannot follow it, you lose points.

## 1. Architecture

## 2. Design decisions

## 3. Setup
_Exact dependencies, versions, and hardware assumptions. Written so that someone
starting from a clean machine can follow it._

Rust must be installed on the machine. If you use VS Code, see the [official Rust documentation](https://code.visualstudio.com/docs/languages/rust).

1. Install the Rust toolchain using [rustup](https://rustup.rs). The installer supports Windows, macOS, and Linux.
2. The Rust Analyzer extension is available in the VS Code Marketplace.
3. Check that Rust is installed (this workspace requires Rust 1.96 or later):
   ```sh
   rustc --version
   cargo --version
   rustup show
   ```
4. The formatting and lint components can be installed or refreshed with:
   ```sh
   rustup component add rustfmt clippy
   ```
5. Clone the OpenStack Keystone fork (our testing fork). Our code is on the `demo-3` branch, so clone that branch:
   ```sh
   git clone -b demo-3 https://github.com/millionsouls/keystone.git
   cd keystone
   git branch --show-current
   ```
6. The last command should print `demo-3`.
7. Keystone needs `protoc` to build. On macOS, run `brew install protobuf`. On Ubuntu, run:
   ```sh
   sudo apt-get install protobuf-compiler pkg-config libssl-dev
   ```

## 4. Running the experiments
Run every command inside the fork clone from Setup (`millionsouls/keystone`, branch `demo-3`), not in this repo.

## 5. Claims and Limitations