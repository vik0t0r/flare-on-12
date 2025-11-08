// file_monitor.js
// Full monitoring script:
// - CreateFileA/W, ReadFile, WriteFile (filtered to filenames containing "ntfsm.exe")
// - Per-API colors (Create: cyan, Read: yellow, Write: magenta, MsgBox: green, Custom: blue)
// - MessageBoxA/W suppressed (prints in green)
// - ShellExecuteA/W suppressed: prints parameters instead of executing (prints in red)
// - Hook at RVA 0x2829 prints first arg as C-string
// - Cleans up handle map on CloseHandle

var handleMap = {};  // handle.toString() -> filename

// ANSI colors
const C_CREATE   = "\x1b[36m";  // cyan
const C_READ     = "\x1b[33m";  // yellow
const C_WRITE    = "\x1b[35m";  // magenta
const C_MSGBOX   = "\x1b[32m";  // green
const C_CUSTOM   = "\x1b[34m";  // blue
const C_SHELLEX = "\x1b[31m";  // red
const RESET      = "\x1b[0m";

function now() { return (new Date()).toISOString(); }
function safeAnsiString(p){ try{ return p.isNull() ? "" : Memory.readAnsiString(p); } catch(_){ return "<err>"; } }
function safeUtf16String(p){ try{ return p.isNull() ? "" : Memory.readUtf16String(p); } catch(_){ return "<err>"; } }
function shortHex(buf,max){
  try{
    if(!buf) return "<null>";
    var len = buf.byteLength;
    if(max && len > max) len = max;
    return hexdump(buf, { offset: 0, length: len, header: false, ansi: false });
  } catch(_) { return "<hexerr>"; }
}
function saveHandle(h,name){ try { handleMap[h.toString()] = name; } catch(_) {} }
function removeHandle(h){ try { delete handleMap[h.toString()]; } catch(_) {} }
function getFilename(h){ try { const k = h.toString(); return (k in handleMap) ? handleMap[k] : ("<unknown:"+k+">"); } catch(_) { return "<err>"; } }
function nameMatches(name){ return !!name && name.toLowerCase().indexOf("ntfsm.exe") !== -1; }

// ---- CreateFileA ----
try {
  Interceptor.attach(Module.getExportByName("kernel32.dll","CreateFileA"),{
    onEnter(args){ this.fileName = safeAnsiString(args[0]); },
    onLeave(ret){
      saveHandle(ret, this.fileName);
      if (nameMatches(this.fileName)) {
        console.log("[" + now() + "] " + C_CREATE + "[CreateFileA]" + RESET +
                    " " + C_SHELLEX + this.fileName + RESET);// + " -> handle=" + ret);
      }
    }
  });
} catch (e) { console.error("CreateFileA hook failed:", e); }

// ---- CreateFileW ----
try {
  Interceptor.attach(Module.getExportByName("kernel32.dll","CreateFileW"),{
    onEnter(args){ this.fileName = safeUtf16String(args[0]); },
    onLeave(ret){
      saveHandle(ret, this.fileName);
      if (nameMatches(this.fileName)) {
        console.log("[" + now() + "] " + C_CREATE + "[CreateFileW]" + RESET +
                    " " + this.fileName + " -> handle=" + ret);
      }
    }
  });
} catch (e) { console.error("CreateFileW hook failed:", e); }

// ---- ReadFile (fixed: prints buffer even when lpNumberOfBytesRead is NULL) ----
try {
  Interceptor.attach(Module.getExportByName("kernel32.dll","ReadFile"), {
    onEnter: function (args) {
      this.hFile = args[0];
      this.lpBuffer = args[1];
      this.nToRead = args[2].toInt32();
      this.lpNumberOfBytesRead = args[3];
      this._ts = now();
      this._filename = getFilename(this.hFile);
      this._shouldLog = nameMatches(this._filename);
    },
    onLeave: function (ret) {
      if (!this._shouldLog) return;

      var bytesRead = 0;
      try {
        if (this.lpNumberOfBytesRead && !this.lpNumberOfBytesRead.isNull()) {
          // normal case
          bytesRead = this.lpNumberOfBytesRead.readU32();
        }
      } catch (e) {
        // ignore - we'll try fallback below
        bytesRead = 0;
      }

      var dump = "<no-data>";
      try {
        // If we got bytesRead > 0, use that.
        if (bytesRead > 0 && !this.lpBuffer.isNull()) {
          dump = shortHex(Memory.readByteArray(this.lpBuffer, bytesRead), 128);
        } else {
          // Fallback: if the call succeeded (non-zero return) try to read up to nToRead bytes.
          // Cap fallback to avoid huge reads.
          var MAX_FALLBACK_READ = 4096; // 4 KiB cap
          if (ret.toInt32() !== 0 && !this.lpBuffer.isNull() && this.nToRead > 0) {
            var toRead = Math.min(this.nToRead, MAX_FALLBACK_READ);
            // Attempt to read; if memory invalid this will throw and we'll show <err>
            var arr = Memory.readByteArray(this.lpBuffer, toRead);
            dump = shortHex(arr, 128);
            // Since we don't know actual bytesRead, try to set bytesRead to toRead for reporting.
            bytesRead = toRead;
          }
        }
      } catch (e) {
        dump = "<error reading buffer: " + e + ">";
      }

      console.log("[" + this._ts + "] " + C_READ + "[ReadFile]" + RESET +
                  " file=" + this._filename +
                  " requested=" + this.nToRead + " read=" + bytesRead +
                  " ok=" + ret.toInt32() + "\n" + dump);
    }
  });
} catch (e) {
  console.error("ReadFile hook failed:", e);
}

// ---- WriteFile ----
try {
  Interceptor.attach(Module.getExportByName("kernel32.dll","WriteFile"),{
    onEnter(args){
      this.hFile = args[0]; this.lpBuffer = args[1];
      this.nToWrite = args[2].toInt32(); this.lpNumberOfBytesWritten = args[3];
      this._ts = now(); this._filename = getFilename(this.hFile);
      this._shouldLog = nameMatches(this._filename);

      if(!this._shouldLog){ this._preview = null; return; }
      try{
        if(!this.lpBuffer.isNull() && this.nToWrite > 0){
          var n = Math.min(this.nToWrite, 128);
          this._preview = shortHex(Memory.readByteArray(this.lpBuffer, n), 128);
        } else this._preview = "<no-buffer>";
      } catch(e) { this._preview = "<error reading buffer: "+e+">"; }
    },
    onLeave(ret){
      if(!this._shouldLog) return;
      var written = 0;
      try { if(!this.lpNumberOfBytesWritten.isNull()) written = this.lpNumberOfBytesWritten.readU32(); } catch(_) {}
      console.log("[" + this._ts + "] " + C_WRITE + "[WriteFile]" + RESET +
                  " file=" + this._filename +
                  " requested=" + this.nToWrite + " written=" + written +
                  " ok=" + ret.toInt32() + "\n" + (this._preview || "<no-preview>"));
    }
  });
} catch (e) { console.error("WriteFile hook failed:", e); }

// ---- CloseHandle ----
try {
  Interceptor.attach(Module.getExportByName("kernel32.dll","CloseHandle"),{
    onEnter(args){ this.h = args[0]; },
    onLeave(_){ removeHandle(this.h); }
  });
} catch (e) { console.error("CloseHandle hook failed:", e); }

// ---- MessageBoxA/W suppressed, print in green ----
(function hookMessageBoxes(){
  function logMsg(kind, text, cap, uType){
    console.log("[" + now() + "] " + C_MSGBOX + "[" + kind + "]" + RESET +
                " caption=\"" + cap.replace(/\n/g,"\\n") + "\"" +
                " text=\"" + text.replace(/\n/g,"\\n") + "\"" +
                " uType=0x" + (uType >>> 0).toString(16));
  }

  try {
    const mbA = Module.getExportByName("user32.dll","MessageBoxA");
    Interceptor.replace(mbA, new NativeCallback(function(hWnd, lpText, lpCap, uType) {
      logMsg("MessageBoxA", safeAnsiString(lpText), safeAnsiString(lpCap), uType);
      return 1; // IDOK
    }, 'int', ['pointer','pointer','pointer','uint']));
  } catch (e) { /* ignore */ }

  try {
    const mbW = Module.getExportByName("user32.dll","MessageBoxW");
    Interceptor.replace(mbW, new NativeCallback(function(hWnd, lpText, lpCap, uType) {
      logMsg("MessageBoxW", safeUtf16String(lpText), safeUtf16String(lpCap), uType);
      return 1; // IDOK
    }, 'int', ['pointer','pointer','pointer','uint']));
  } catch (e) { /* ignore */ }
})();

// ---- Suppress ShellExecuteA/W: print parameters and DO NOT execute ----
/*(function hookShellExecute(){
  // Signature:
  // HINSTANCE ShellExecuteA(HWND hwnd, LPCSTR lpOperation, LPCSTR lpFile, LPCSTR lpParameters, LPCSTR lpDirectory, INT nShowCmd);
  // HINSTANCE ShellExecuteW(HWND hwnd, LPCWSTR lpOperation, LPCWSTR lpFile, LPCWSTR lpParameters, LPCWSTR lpDirectory, INT nShowCmd);

  try {
    const seA = Module.getExportByName("shell32.dll", "ShellExecuteA");
    Interceptor.replace(seA, new NativeCallback(function(hWnd, lpOperation, lpFile, lpParameters, lpDirectory, nShowCmd) {
      const op = safeAnsiString(lpOperation);
      const file = safeAnsiString(lpFile);
      const params = safeAnsiString(lpParameters);
      const dir = safeAnsiString(lpDirectory);
      console.log("[" + now() + "] " + C_SHELLEX + "[ShellExecuteA]" + RESET +
                  " op=\"" + op.replace(/\n/g,"\\n") + "\"" +
                  " file=\"" + file.replace(/\n/g,"\\n") + "\"" +
                  " params=\"" + params.replace(/\n/g,"\\n") + "\"" +
                  " dir=\"" + dir.replace(/\n/g,"\\n") + "\"" +
                  " nShowCmd=0x" + (nShowCmd >>> 0).toString(16));
      // Do NOT execute — pretend success by returning >32 (HINSTANCE success)
      return ptr("0x21"); // 33 decimal, indicates success
    }, 'pointer', ['pointer','pointer','pointer','pointer','pointer','int']));
  } catch (e) {
    console.error("ShellExecuteA hook failed:", e);
  }

  // Also hook ShellExecuteW for Unicode callers (optional but handy)
  try {
    const seW = Module.getExportByName("shell32.dll", "ShellExecuteW");
    Interceptor.replace(seW, new NativeCallback(function(hWnd, lpOperation, lpFile, lpParameters, lpDirectory, nShowCmd) {
      const op = safeUtf16String(lpOperation);
      const file = safeUtf16String(lpFile);
      const params = safeUtf16String(lpParameters);
      const dir = safeUtf16String(lpDirectory);
      console.log("[" + now() + "] " + C_SHELLEX + "[ShellExecuteW]" + RESET +
                  " op=\"" + op.replace(/\n/g,"\\n") + "\"" +
                  " file=\"" + file.replace(/\n/g,"\\n") + "\"" +
                  " params=\"" + params.replace(/\n/g,"\\n") + "\"" +
                  " dir=\"" + dir.replace(/\n/g,"\\n") + "\"" +
                  " nShowCmd=0x" + (nShowCmd >>> 0).toString(16));
      return ptr("0x21"); // pretend success
    }, 'pointer', ['pointer','pointer','pointer','pointer','pointer','int']));
  } catch (e) {
    console.error("ShellExecuteW hook failed:", e);
  }
})();*/
const exitWindowsEx = Module.getExportByName("user32.dll", "ExitWindowsEx");

Interceptor.replace(exitWindowsEx, new NativeCallback(function (uFlags, dwReason) {
    console.log("[*] ExitWindowsEx called!");
    console.log("    Flags = 0x" + uFlags.toString(16) + " Reason = " + dwReason);
    console.log("    Blocking logout/shutdown...");
    // Return FALSE (0) to indicate failure (prevents logout)
    return 0;
}, "int", ["uint32", "uint32"]));

