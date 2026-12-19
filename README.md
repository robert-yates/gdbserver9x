# gdbserver9x

# Info

`gdbserver9x` is a very hacked together gdbserver implementation for debugging 32bits exes on old windows machines. It works best with [BinaryNinja's](https://binary.ninja/) `GDP RSP` adapter. Tested on Windows 98SE, Windows 2000-SP4 and Windows XP-SP3

## Building

The tested toolchain is Microsoft Visual Studio 6.0 / Visual C++ 6.0
targeting 32-bit x86 Windows.

A helper script is available at `build\build.cmd`. Update `TOOLCHAIN_DIR` in
that script to match your Visual Studio 6.0 installation, then run it from the
`build` directory:

```bat
cd build
build.cmd
```

The script compiles the C sources and writes `gdbserver9x.exe` into `build`.
If you use another compatible toolchain, compile the project as a Win32 console
program and link against Winsock 2 (`ws2_32.lib`) plus the normal Win32 system
libraries.

## Usage

```text
gdbserver9x.exe HOST:PORT PROGRAM [ARGS...]
```

Example:

```bat
gdbserver9x.exe 0.0.0.0:31337 C:\targets\hello.exe arg1 arg2
```

To enable verbose packet and debugger logging, set `GDBLOG` before launching:

```bat
set GDBLOG=1
gdbserver9x.exe 0.0.0.0:31337 C:\targets\hello.exe
```

```bat
set GDBRESTART=1
```

will restart the server on exit

## Limitations

- Only 32-bit Windows debuggees are in scope.  
- The server launches a new process; it does not attach to an existing process.  
- While the debuggee is running, the main loop waits for the next Windows debug
  event and ~~does not process arbitrary incoming RSP packets~~ reads only an
  interrupt (`\x03`) from the client.  
- ~~Hardware breakpoints and watchpoints, are not currently implemented.~~  
- Binary Ninja's LLDB adapter is not supported; use its `GDB RSP` adapter.  
- Exceptions the program handles itself (an access violation caught by its own
  `__try`/`__except`, C++ exceptions) reach it only if the client passes them
  on (`C`/`vCont;C` with the signal). A plain continue discards the exception,
  as GDB's protocol says, so the faulting instruction runs again, forever.
  - IDA: set the signal (SIGSEGV for an access violation) to "pass to
    application" in Debugger options > Edit exceptions, or answer its prompt.
  - Binary Ninja's `GDB RSP` adapter has no way to pass an exception yet, so
    such a program loops at its first one.  

## History

v1.0  
  - inital release not battle tested  

v1.1  
  - allows round trip debugging via `GDBRESTART` var  
  - allows register writes  
  - allows memory writes  
  
v1.2  
  - fix deadlock when reading module list on windows 2000  
  
v1.3  
  - qGetTIBAddr,vFile and qXfer:libraries:read+ support for IDA 9.4  

v2.0
  - Support for exception decisions (`C`/`S` and `vCont;C`/`vCont;S` pass an exception to the program)  
  - fix lost breakpoints after reading another thread's registers with a thread suffix  
  - `QGdbServer9x.Extensions` switch, advertised in `qSupported`  
  - exception code, first/second chance and address in stop replies (LLDB's `reason:exception;description:`)  
  - the whole memory map in one transfer (`qXfer:gdbserver9x-regions:read`)  
  - interrupt the running program (`\x03`), and kill it while it runs  
  - `vFile` file transfers send binary data at full length (module files can be fetched)  
  - hardware breakpoints and watchpoints (`Z1`, `Z2`, `Z4`)  
  - DLL load/unload and thread start/exit stops (`library:`, `QThreadEvents`)  
  - fix the trap flag being cleared on the wrong thread after a step  
  - other threads are held while one steps off a breakpoint, so none runs past it  
  - `OutputDebugString` text sent to the client (`O` packets)  
  - bigger packets (`PacketSize=3f00`, 4 KiB memory reads and writes)  
  - library list gives sections in PE order without the header entry: fixes IDA's breakpoints  
  - library names are Windows paths and `qXfer:exec-file` gives the program's real path: IDA lists it once  
  - Windows 9x thread ids have their top bit cleared, so IDA and Binary Ninja can tell threads apart  
  
  Tested with IDA 9.5 / Binary Ninja 6.0 / BinAtlas(pvt tool) on Windows 98SE / Windows 2000SP3.  
  
have fun  
/yates.