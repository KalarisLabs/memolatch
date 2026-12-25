#!/usr/bin/env node
"use strict";

const { spawnSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");

const EXE = process.platform === "win32" ? "memolatch.exe" : "memolatch";

function realPathOrNull(target) {
  try {
    return fs.realpathSync(target);
  } catch {
    return null;
  }
}

function isRunnableFile(filePath, selfRealPath) {
  if (!filePath || !fs.existsSync(filePath)) {
    return false;
  }
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) {
      return false;
    }
    if (process.platform !== "win32") {
      fs.accessSync(filePath, fs.constants.X_OK);
    }
  } catch {
    return false;
  }
  const resolved = realPathOrNull(filePath);
  if (selfRealPath && resolved && resolved === selfRealPath) {
    return false;
  }
  return true;
}

function findInPath(selfRealPath) {
  const pathEnv = process.env.PATH || "";
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) {
      continue;
    }
    const candidate = path.join(dir, EXE);
    if (isRunnableFile(candidate, selfRealPath)) {
      return candidate;
    }
  }
  return null;
}

function resolveBinary() {
  const selfRealPath = realPathOrNull(__filename);
  const home = os.homedir();
  const userDefaultBin =
    process.platform === "win32"
      ? path.join(
          process.env.LOCALAPPDATA || path.join(home, "AppData", "Local"),
          "memolatch",
          "bin",
          EXE
        )
      : path.join(home, ".local", "bin", EXE);

  const candidates = [
    process.env.MEMOLATCH_BIN,
    path.join(__dirname, EXE),
    path.join(__dirname, "..", "..", "target", "release", EXE),
    userDefaultBin,
  ];

  for (const candidate of candidates) {
    if (isRunnableFile(candidate, selfRealPath)) {
      return candidate;
    }
  }

  return findInPath(selfRealPath);
}

const binaryPath = resolveBinary();

if (!binaryPath) {
  const installCmd =
    process.platform === "win32"
      ? "irm https://raw.githubusercontent.com/KalarisLabs/memolatch/main/install.ps1 | iex"
      : "curl -fsSL https://raw.githubusercontent.com/KalarisLabs/memolatch/main/install.sh | sh";
  console.error(
    [
      "memolatch: native binary not found.",
      "Install the prebuilt Rust binary:",
      `  ${installCmd}`,
      "Or build from source:",
      "  cargo install --git https://github.com/KalarisLabs/memolatch --locked memolatch-cli",
    ].join("\n")
  );
  process.exit(1);
}

const result = spawnSync(binaryPath, process.argv.slice(2), {
  stdio: "inherit",
  shell: false,
});

if (result.error) {
  console.error(`memolatch: failed to execute ${binaryPath}: ${result.error.message}`);
  process.exit(1);
}

if (result.signal) {
  process.kill(process.pid, result.signal);
}

process.exit(result.status ?? 0);
