// Process hardening for the local vault, which holds the root key in memory.
// On Linux, PR_SET_DUMPABLE 0 stops a process of the same user attaching with
// ptrace or reading /proc/<pid>/mem (Yama or not), and RLIMIT_CORE = 0 blocks
// core dumps. On macOS, RLIMIT_CORE = 0 blocks core dumps and PT_DENY_ATTACH
// blocks debugger attachment even for unsigned/source runs unless the caller
// opts out explicitly via options.allowAttach.

import { dlopen, FFIType } from "bun:ffi"

const PR_SET_DUMPABLE = 4
const PR_GET_DUMPABLE = 3
// RLIMIT_CORE is 4 on both Linux (x86_64/arm64) and macOS (Darwin).
const RLIMIT_CORE = 4
const PT_DENY_ATTACH = 31
const LINUX_LIBC = ["libc.so.6", "libc.musl-x86_64.so.1", "libc.musl-aarch64.so.1"]
const DARWIN_LIBSYSTEM = "/usr/lib/libSystem.B.dylib"

export type Hardening = { dumpable: "off" | "unsupported" | "failed"; detail: string | null }
export type DarwinSyscalls = {
  setCoreZero: () => number
  denyAttach: () => number
}
export type HardenOptions = {
  allowAttach?: boolean
  darwinSyscalls?: DarwinSyscalls | null
}

type LinuxSyscalls = {
  prctl: (option: number, arg: number) => number
  setCoreZero: () => number
}

function loadLinux(): LinuxSyscalls | null {
  for (const name of LINUX_LIBC) {
    try {
      const lib = dlopen(name, {
        prctl: { args: [FFIType.i32, FFIType.u64, FFIType.u64, FFIType.u64, FFIType.u64], returns: FFIType.i32 },
        setrlimit: { args: [FFIType.i32, FFIType.ptr], returns: FFIType.i32 },
      })
      return {
        prctl: (option, arg) => lib.symbols.prctl(option, arg, 0, 0, 0),
        setCoreZero: () => lib.symbols.setrlimit(RLIMIT_CORE, new BigUint64Array([0n, 0n])),
      }
    } catch {
      continue
    }
  }
  return null
}

function loadDarwin(): DarwinSyscalls | null {
  try {
    const lib = dlopen(DARWIN_LIBSYSTEM, {
      setrlimit: { args: [FFIType.i32, FFIType.ptr], returns: FFIType.i32 },
      ptrace: { args: [FFIType.i32, FFIType.i32, FFIType.ptr, FFIType.i32], returns: FFIType.i32 },
    })
    return {
      setCoreZero: () => lib.symbols.setrlimit(RLIMIT_CORE, new BigUint64Array([0n, 0n])),
      denyAttach: () => lib.symbols.ptrace(PT_DENY_ATTACH, 0, null, 0),
    }
  } catch {
    return null
  }
}

export function hardenProcess(platform: NodeJS.Platform = process.platform, options: HardenOptions = {}): Hardening {
  if (platform === "linux") {
    const sys = loadLinux()
    if (!sys) return { dumpable: "failed", detail: "libc could not be loaded" }
    if (sys.prctl(PR_SET_DUMPABLE, 0) !== 0 || sys.prctl(PR_GET_DUMPABLE, 0) !== 0) {
      return { dumpable: "failed", detail: "prctl refused" }
    }
    if (sys.setCoreZero() !== 0) {
      return { dumpable: "failed", detail: "setrlimit(RLIMIT_CORE) refused" }
    }
    return { dumpable: "off", detail: null }
  }
  if (platform === "darwin") {
    const sys = options.darwinSyscalls !== undefined ? options.darwinSyscalls : loadDarwin()
    if (!sys) return { dumpable: "failed", detail: "libSystem could not be loaded" }
    if (sys.setCoreZero() !== 0) {
      return { dumpable: "failed", detail: "setrlimit(RLIMIT_CORE) refused" }
    }
    if (options.allowAttach !== true && sys.denyAttach() !== 0) {
      return { dumpable: "failed", detail: "ptrace(PT_DENY_ATTACH) refused" }
    }
    return { dumpable: "off", detail: null }
  }
  return { dumpable: "unsupported", detail: `not needed on ${platform}` }
}
