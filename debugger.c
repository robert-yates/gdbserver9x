#include "context.h"
#include "windows.h"
#include "stdio.h"
#include "stdlib.h"

int wait_for_interesting_stop();
static int wait_for_stop(int interruptible);
int rsp_poll_interrupt(void);
void add_thread(DWORD tid, HANDLE hThread);
void remove_thread(DWORD tid);
DWORD exception_to_signal(DWORD code);
DWORD reg_by_index(CONTEXT* c, int n, int* ok);
int write_reg_by_index(CONTEXT* c, int n, DWORD v);
int find_bp_by_addr(DWORD addr);
int alloc_bp_slot();
int write_debuggee_byte(DWORD addr, BYTE value);
int read_debuggee_byte(DWORD addr, BYTE* value);
void maybe_flush_icache(LPCVOID addr, SIZE_T len);
int get_context_for_current(CONTEXT* ctx);
int set_context_for_current(CONTEXT* ctx);
int handle_possible_swbreak_hit(void);
void make_stop_reply(char* out, int outsz);
void patch_breakpoints_out_of_memory_read(DWORD addr, BYTE* buf, DWORD len);
DWORD get_first_section_rva_from_file(const char* path);
void populate_module_sections_from_pe(struct modules* m);
static void invalidate_thread_caches(void);
static int hw_in_use(void);
static int apply_hw_to_thread(HANDLE h, int skip);
static int hw_slot_hit(HANDLE h);
HANDLE find_thread(DWORD tid);
static int read_remote(DWORD addr, void* buf, DWORD size);
static void remember_loaded_dll(const LOAD_DLL_DEBUG_INFO* d);
static void forget_unloaded_dll(DWORD base);
static void send_debug_string(const OUTPUT_DEBUG_STRING_INFO* d);
int send_packet_len(const char* payload, int len);
void add_or_update_module(DWORD base, DWORD size, const char* path);
void set_single_step_flag(void);
void clear_single_step_flag_of(DWORD tid);
void set_pc(DWORD addr);
DWORD continue_status(int pass);

struct held_threads {
    HANDLE h[MAX_THREADS];
    int count;
};

static struct held_threads* s_holding = NULL;

static void hold_other_threads(DWORD tid, struct held_threads* held) {
    int i;

    s_holding = held;
    held->count = 0;
    for (i = 0; i < g_ctx.dbg.thread_count; ++i) {
        HANDLE h = g_ctx.dbg.threads[i].hThread;
        if (g_ctx.dbg.threads[i].tid != tid && h && SuspendThread(h) != (DWORD)-1)
            held->h[held->count++] = h;
    }
}

static void release_held_threads(struct held_threads* held) {
    int i;

    for (i = 0; i < held->count; ++i)
        ResumeThread(held->h[i]);
    held->count = 0;
    s_holding = NULL;
}

void cleanup_debuggee(int terminate) {
    int i;

    if (terminate && g_ctx.dbg.process_handle) {
        TerminateProcess(g_ctx.dbg.process_handle, 0);
    }

    if (g_ctx.dbg.have_pending_event) {
        ContinueDebugEvent(g_ctx.dbg.last_event.dwProcessId, g_ctx.dbg.last_event.dwThreadId, DBG_CONTINUE);
        g_ctx.dbg.have_pending_event = 0;
    }

    if (terminate && g_ctx.dbg.process_handle) {

        // drain the queue whilst waiting for TerminateProcess's signal
        DEBUG_EVENT ev;
        DWORD start = GetTickCount();
        for (;;) {
            DWORD elapsed = GetTickCount() - start;
            DWORD timeout = elapsed >= 2000 ? 0 : 2000 - elapsed;
            if (!WaitForDebugEvent(&ev, timeout))
                break;
            if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT)
                CloseHandle(ev.u.LoadDll.hFile);
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT)
                break;
        }
    }

    for (i = 0; i < g_ctx.dbg.thread_count; ++i) {
        if (g_ctx.dbg.threads[i].hThread) {
            CloseHandle(g_ctx.dbg.threads[i].hThread);
            g_ctx.dbg.threads[i].hThread = NULL;
        }
    }
    g_ctx.dbg.thread_count = 0;

    if (g_ctx.dbg.process_handle) {
        CloseHandle(g_ctx.dbg.process_handle);
        g_ctx.dbg.process_handle = NULL;
    }

    for (i = 0; i < MAX_VFILES; ++i) {
        if (g_ctx.mod.vfiles[i].in_use) {
            CloseHandle(g_ctx.mod.vfiles[i].handle);
            g_ctx.mod.vfiles[i].in_use = 0;
            g_ctx.mod.vfiles[i].handle = NULL;
        }
    }

    invalidate_thread_caches();
}

int launch_debuggee(const char* cmdline) {

    STARTUPINFO si;
    PROCESS_INFORMATION pi;
    char exe_path[MAX_PATH];
    const char* p;
    const char* exe_end;
    size_t exe_len;

    if (!cmdline || !cmdline[0]) {
        printf("[launch_debuggee]: empty cmdline\n");
        return 0;
    }

    p = cmdline;
    while (*p == ' ' || *p == '\t')
        p++;
    exe_end = p;
    while (*exe_end && *exe_end != ' ' && *exe_end != '\t')
        exe_end++;
    exe_len = (size_t)(exe_end - p);
    if (exe_len >= sizeof(exe_path))
        exe_len = sizeof(exe_path) - 1;
    memcpy(exe_path, p, exe_len);
    exe_path[exe_len] = '\0';

    GetFullPathName(exe_path, sizeof(g_ctx.mod.exec_file), g_ctx.mod.exec_file, NULL);

    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);

    if (!CreateProcess(NULL, (LPSTR)cmdline, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi)) {
        printf("[launch_debuggee]: CreateProcess failed: %lu\n", GetLastError());
        return 0;
    }

    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);

    if (!wait_for_interesting_stop())
        return 0;

    if (g_ctx.dbg.process_exited) {
        fprintf(stdout,
                "[launch_debuggee]: '%s' exited during startup (code 0x%lx) before reaching its entry point.\n"
                "  This usually means a missing DLL or failed initialization - there is nothing to debug.\n",
                cmdline, g_ctx.dbg.exit_code);
        return 0;
    }

    return 1;
}

int wait_for_interesting_stop() {
    return wait_for_stop(0);
}

int wait_for_interesting_stop_or_interrupt(void) {
    return wait_for_stop(1);
}

static void suspend_all_for_interrupt(void) {
    int i;

    for (i = 0; i < g_ctx.dbg.thread_count; ++i)
        SuspendThread(g_ctx.dbg.threads[i].hThread);

    g_ctx.dbg.suspended = 1;
    g_ctx.dbg.last_hw_hit = 0;
    g_ctx.dbg.last_library_event = 0;
    g_ctx.dbg.last_thread_event = 0;
    g_ctx.dbg.last_signal = 2; /* SIGINT */
    g_ctx.dbg.last_stop_was_breakpoint = 0;
    g_ctx.dbg.last_stop_was_single_step = 0;
    if (g_ctx.dbg.thread_count > 0)
        g_ctx.dbg.current_tid = g_ctx.dbg.threads[0].tid;
    invalidate_thread_caches();
}

void leave_suspended(void) {
    int i;

    if (!g_ctx.dbg.suspended)
        return;

    for (i = 0; i < g_ctx.dbg.thread_count; ++i)
        ResumeThread(g_ctx.dbg.threads[i].hThread);

    g_ctx.dbg.suspended = 0;
    invalidate_thread_caches();
}

static int wait_for_stop(int interruptible) {
    DEBUG_EVENT ev;
    DWORD cont = 0;

    for (;;) {
        /* Interruptible: in 50 ms slices, looking for the interrupt between them. */
        if (!WaitForDebugEvent(&ev, interruptible ? 50 : INFINITE)) {
            if (interruptible) {
                /* A timeout (ERROR_SEM_TIMEOUT on NT; 9x may say otherwise): no event yet. */
                if (GetLastError() != ERROR_SEM_TIMEOUT)
                    Sleep(50);
                if (rsp_poll_interrupt()) {
                    printf("[debugger]: interrupted: every thread suspended\n");
                    suspend_all_for_interrupt();
                    return 1;
                }
                continue;
            }
            printf("WaitForDebugEvent failed: %lu\n", GetLastError());
            return 0;
        }

        g_ctx.dbg.last_event = ev;
        g_ctx.dbg.have_pending_event = 1;
        g_ctx.dbg.current_tid = ev.dwThreadId;
        g_ctx.dbg.last_library_event = 0;
        g_ctx.dbg.last_thread_event = 0;

        switch (ev.dwDebugEventCode) {
            case CREATE_PROCESS_DEBUG_EVENT: {
                printf("[debugger]: CREATE_PROCESS_DEBUG_EVENT pid=%lu tid=%lu\n", ev.dwProcessId, ev.dwThreadId);
                g_ctx.mod.modules_changed = 1;
                g_ctx.dbg.process_exited = 0;
                g_ctx.dbg.exit_code = 0;
                g_ctx.dbg.process_id = ev.dwProcessId;
                g_ctx.dbg.process_handle = ev.u.CreateProcessInfo.hProcess;
                g_ctx.mod.main_module_base = (DWORD)ev.u.CreateProcessInfo.lpBaseOfImage;
                add_thread(ev.dwThreadId, ev.u.CreateProcessInfo.hThread);
                CloseHandle(ev.u.CreateProcessInfo.hFile);
                cont = DBG_CONTINUE;
                break;
            }

            case CREATE_THREAD_DEBUG_EVENT: {
                printf("[debugger]: CREATE_THREAD_DEBUG_EVENT pid=%lu tid=%lu\n", ev.dwProcessId, ev.dwThreadId);
                add_thread(ev.dwThreadId, ev.u.CreateThread.hThread);
                if (s_holding && s_holding->count < MAX_THREADS && SuspendThread(ev.u.CreateThread.hThread) != (DWORD)-1)
                    s_holding->h[s_holding->count++] = ev.u.CreateThread.hThread; /* held with the others */
                if (hw_in_use())
                    apply_hw_to_thread(ev.u.CreateThread.hThread, -1); /* the debug registers in every thread */
                if (g_ctx.rsp.thread_events) {
                    /* QThreadEvents: a stop, "create", on the new thread */
                    g_ctx.dbg.last_thread_event = 1;
                    g_ctx.dbg.last_stop_was_breakpoint = 0;
                    g_ctx.dbg.last_stop_was_single_step = 0;
                    g_ctx.dbg.last_hw_hit = 0;
                    g_ctx.dbg.last_signal = 5;
                    return 1;
                }
                cont = DBG_CONTINUE;
                break;
            }

            case EXIT_THREAD_DEBUG_EVENT: {
                printf("[debugger]: EXIT_THREAD_DEBUG_EVENT pid=%lu tid=%lu\n", ev.dwProcessId, ev.dwThreadId);
                remove_thread(ev.dwThreadId);
                if (g_ctx.rsp.thread_events) {
                    /* QThreadEvents: reported as "w", the thread's exit */
                    g_ctx.dbg.last_thread_event = 2;
                    g_ctx.dbg.exited_tid = ev.dwThreadId;
                    g_ctx.dbg.thread_exit_code = ev.u.ExitThread.dwExitCode;
                    return 1;
                }
                cont = DBG_CONTINUE;
                break;
            }

            case LOAD_DLL_DEBUG_EVENT: {
                printf("[debugger]: LOAD_DLL_DEBUG_EVENT pid=%lu tid=%lu\n", ev.dwProcessId, ev.dwThreadId);
                remember_loaded_dll(&ev.u.LoadDll);
                g_ctx.mod.modules_changed = 1;
                CloseHandle(ev.u.LoadDll.hFile);
                if (g_ctx.rsp.extensions) {
                    /* With the extensions on: a stop, "library", before the DLL's code runs */
                    g_ctx.dbg.last_library_event = 1;
                    g_ctx.dbg.last_stop_was_breakpoint = 0;
                    g_ctx.dbg.last_stop_was_single_step = 0;
                    g_ctx.dbg.last_hw_hit = 0;
                    g_ctx.dbg.last_signal = 5;
                    return 1;
                }
                cont = DBG_CONTINUE;
                break;
            }

            case UNLOAD_DLL_DEBUG_EVENT: {
                printf("[debugger]: UNLOAD_DLL_DEBUG_EVENT pid=%lu tid=%lu\n", ev.dwProcessId, ev.dwThreadId);
                forget_unloaded_dll((DWORD)ev.u.UnloadDll.lpBaseOfDll);
                g_ctx.mod.modules_changed = 1;
                if (g_ctx.rsp.extensions) {
                    g_ctx.dbg.last_library_event = 1;
                    g_ctx.dbg.last_stop_was_breakpoint = 0;
                    g_ctx.dbg.last_stop_was_single_step = 0;
                    g_ctx.dbg.last_hw_hit = 0;
                    g_ctx.dbg.last_signal = 5;
                    return 1;
                }
                cont = DBG_CONTINUE;
                break;
            }
            case OUTPUT_DEBUG_STRING_EVENT: {
                printf("[debugger]: OUTPUT_DEBUG_STRING_EVENT pid=%lu tid=%lu\n", ev.dwProcessId, ev.dwThreadId);
                if (g_ctx.rsp.resuming)
                    send_debug_string(&ev.u.DebugString); /* the protocol's console output, before the stop reply */
                cont = DBG_CONTINUE;
                break;
            }

            case EXIT_PROCESS_DEBUG_EVENT: {
                printf("[debugger]: EXIT_PROCESS_DEBUG_EVENT pid=%lu tid=%lu exit_code=0x%lx\n", ev.dwProcessId, ev.dwThreadId,
                       ev.u.ExitProcess.dwExitCode);
                g_ctx.dbg.last_signal = 0;
                g_ctx.dbg.process_exited = 1;
                g_ctx.dbg.exit_code = ev.u.ExitProcess.dwExitCode;

                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                g_ctx.dbg.have_pending_event = 0;
                return 1;
            }

            case EXCEPTION_DEBUG_EVENT: {
                printf("[debugger]: EXCEPTION_DEBUG_EVENT pid=%lu tid=%lu code=0x%08lx\n", ev.dwProcessId, ev.dwThreadId,
                       ev.u.Exception.ExceptionRecord.ExceptionCode);
                g_ctx.dbg.last_stop_was_breakpoint = 0;
                g_ctx.dbg.last_stop_was_single_step = (ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_SINGLE_STEP);
                g_ctx.dbg.last_hw_hit = 0;

                /* A debug register's hit comes as a single step: DR6 says which. */
                if (ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_SINGLE_STEP && hw_in_use()) {
                    int hit = hw_slot_hit(find_thread(ev.dwThreadId));
                    if (hit) {
                        printf("[debugger]: hardware breakpoint %d hit\n", hit - 1);
                        g_ctx.dbg.last_hw_hit = hit;
                        g_ctx.dbg.last_stop_was_single_step = 0;
                        g_ctx.dbg.last_signal = 5; /* SIGTRAP */
                        return 1;
                    }
                }

                if (ev.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_BREAKPOINT) {
                    printf("[debugger]: Hit breakpoint at EIP=0x%08lx\n", ev.u.Exception.ExceptionRecord.ExceptionAddress);
                    if (handle_possible_swbreak_hit()) {
                        printf("[debugger]: Handled breakpoint hit at 0x%08lx\n", ev.u.Exception.ExceptionRecord.ExceptionAddress);
                        g_ctx.dbg.last_signal = 5; /* SIGTRAP */
                        return 1;
                    }
                    printf("[debugger]: Unhandled breakpoint at 0x%08lx\n", ev.u.Exception.ExceptionRecord.ExceptionAddress);
                }

                g_ctx.dbg.last_signal = exception_to_signal(ev.u.Exception.ExceptionRecord.ExceptionCode);
                printf("[debugger]: Mapped exception code 0x%08lx to signal %lu\n", ev.u.Exception.ExceptionRecord.ExceptionCode,
                       g_ctx.dbg.last_signal);
                return 1;
            }

            default: {
                fprintf(stdout, "[debugger]: UNKNOWN_EVENT %lu pid=%lu tid=%lu\n", ev.dwDebugEventCode, ev.dwProcessId, ev.dwThreadId);
                ExitProcess(-1);
            }
        }

        g_ctx.dbg.have_pending_event = 0;
        invalidate_thread_caches();
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, cont);
    }
}

void set_pc_if_present(const char* pkt) {
    if (pkt[1] == 0)
        return;

    set_pc(strtoul(pkt + 1, NULL, 16));
}

void set_pc(DWORD addr) {
    CONTEXT c;

    if (get_context_for_current(&c)) {
        c.Eip = addr;
        set_context_for_current(&c);
    }
}

int handle_possible_swbreak_hit(void) {
    CONTEXT c;
    DWORD bp_addr;
    int idx;

    if (!get_context_for_current(&c))
        return 0;

    bp_addr = c.Eip - 1;

    idx = find_bp_by_addr(bp_addr);
    if (idx < 0 || !g_ctx.dbg.bps[idx].inserted)
        return 0;

    /*
       Restore original instruction byte.
    */
    if (!write_debuggee_byte(bp_addr, g_ctx.dbg.bps[idx].original_byte))
        return 0;

    g_ctx.dbg.bps[idx].inserted = 0;
    g_ctx.dbg.inserted_bp_count--;

    /*
       Rewind EIP so the frontend sees execution stopped at the
       breakpoint address, not one byte after it.
    */
    c.Eip = bp_addr;
    set_context_for_current(&c);

    g_ctx.dbg.last_stop_was_breakpoint = 1;
    return 1;
}

int find_bp_at_current_eip(void) {
    CONTEXT c;

    if (!get_context_for_current(&c))
        return -1;

    return find_bp_by_addr(c.Eip);
}

int ensure_bp_temporarily_removed(int idx) {
    if (idx < 0)
        return 1;

    if (!g_ctx.dbg.bps[idx].used)
        return 1;

    if (!g_ctx.dbg.bps[idx].inserted)
        return 1;

    if (!write_debuggee_byte(g_ctx.dbg.bps[idx].addr, g_ctx.dbg.bps[idx].original_byte))
        return 0;

    g_ctx.dbg.bps[idx].inserted = 0;
    g_ctx.dbg.inserted_bp_count--;
    return 1;
}

int reinsert_bp(int idx) {
    if (idx < 0)
        return 1;

    if (!g_ctx.dbg.bps[idx].used)
        return 1;

    if (g_ctx.dbg.bps[idx].inserted)
        return 1;

    if (!write_debuggee_byte(g_ctx.dbg.bps[idx].addr, 0xCC))
        return 0;

    g_ctx.dbg.bps[idx].inserted = 1;
    g_ctx.dbg.inserted_bp_count++;
    return 1;
}

int continue_pending_event(DWORD status) {
    if (!g_ctx.dbg.have_pending_event)
        return 1;

    invalidate_thread_caches();

    if (!ContinueDebugEvent(g_ctx.dbg.last_event.dwProcessId, g_ctx.dbg.last_event.dwThreadId, status)) {
        printf("ContinueDebugEvent failed: %lu\n", GetLastError());
        return 0;
    }

    g_ctx.dbg.have_pending_event = 0;
    return 1;
}

HANDLE find_thread(DWORD tid) {
    int i;
    for (i = 0; i < g_ctx.dbg.thread_count; ++i) {
        if (g_ctx.dbg.threads[i].tid == tid)
            return g_ctx.dbg.threads[i].hThread;
    }
    return NULL;
}

/*
   Thread ids as clients see them. Windows 9x's are scrambled pointers
   (0xFFFxxxxx) that IDA clamps to 0x7fffffff and Binary Ninja reads as 0, so
   the top bit is cleared on the way out. It is the same in every thread of a
   9x process (one pointer range, one scrambling value), so nothing is lost;
   NT's ids are below 0x80000000 and pass unchanged. Every id that goes out
   goes through client_tid, every id that comes in through server_tid.
*/
DWORD client_tid(DWORD tid) {
    return tid & 0x7FFFFFFF;
}

DWORD server_tid(DWORD id) {
    int i;
    for (i = 0; i < g_ctx.dbg.thread_count; ++i) {
        if (client_tid(g_ctx.dbg.threads[i].tid) == id)
            return g_ctx.dbg.threads[i].tid;
    }
    return id; /* not a thread of ours: as it came, for the caller to refuse */
}

static void invalidate_thread_caches(void) {
    g_ctx.dbg.cached_ctx_tid = 0;
    g_ctx.dbg.cached_g_reply_valid = 0;
}

int get_context_for_current(CONTEXT* ctx) {
    HANDLE ht;

    if (g_ctx.dbg.cached_ctx_tid != 0 && g_ctx.dbg.cached_ctx_tid == g_ctx.dbg.current_tid) {
        memcpy(ctx, &g_ctx.dbg.cached_ctx, sizeof(*ctx));
        return 1;
    }

    ht = find_thread(g_ctx.dbg.current_tid);

    if (!ht)
        return 0;

    memset(ctx, 0, sizeof(*ctx));
    ctx->ContextFlags = CONTEXT_FULL | CONTEXT_SEGMENTS;

    if (!GetThreadContext(ht, ctx)) {
        printf("GetThreadContext failed tid=%lu err=%lu\n", g_ctx.dbg.current_tid, GetLastError());
        return 0;
    }

    memcpy(&g_ctx.dbg.cached_ctx, ctx, sizeof(*ctx));
    g_ctx.dbg.cached_ctx_tid = g_ctx.dbg.current_tid;

    return 1;
}

int set_context_for_current(CONTEXT* ctx) {
    HANDLE ht = find_thread(g_ctx.dbg.current_tid);

    if (!ht)
        return 0;

    if (!SetThreadContext(ht, ctx)) {
        printf("SetThreadContext failed tid=%lu err=%lu\n", g_ctx.dbg.current_tid, GetLastError());
        return 0;
    }

    memcpy(&g_ctx.dbg.cached_ctx, ctx, sizeof(*ctx));
    g_ctx.dbg.cached_ctx_tid = g_ctx.dbg.current_tid;
    g_ctx.dbg.cached_g_reply_valid = 0;

    return 1;
}

typedef LONG(WINAPI* PFN_NtQueryInformationThread)(HANDLE ThreadHandle, ULONG ThreadInformationClass, PVOID ThreadInformation,
                                                   ULONG ThreadInformationLength, ULONG* ReturnLength);

#define ThreadBasicInformationClass 0

typedef struct _THREAD_BASIC_INFO_32 {
    LONG ExitStatus;
    DWORD TebBaseAddress;
    DWORD UniqueProcessId;
    DWORD UniqueThreadId;
    DWORD AffinityMask;
    LONG Priority;
    LONG BasePriority;
} THREAD_BASIC_INFO_32;

int get_tib_address(DWORD tid, DWORD* out) {
    static PFN_NtQueryInformationThread pNtQIT = NULL;
    static int resolved = 0;
    HANDLE ht;

    ht = find_thread(tid);
    if (!ht)
        return 0;

    if (!resolved) {
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");

        if (!ntdll)
            ntdll = LoadLibraryA("ntdll.dll");

        if (ntdll)
            pNtQIT = (PFN_NtQueryInformationThread)GetProcAddress(ntdll, "NtQueryInformationThread");

        resolved = 1;
    }

    if (pNtQIT) {
        THREAD_BASIC_INFO_32 tbi;
        LONG status;

        memset(&tbi, 0, sizeof(tbi));
        status = pNtQIT(ht, ThreadBasicInformationClass, &tbi, sizeof(tbi), NULL);

        if (status >= 0 && tbi.TebBaseAddress != 0) {
            *out = tbi.TebBaseAddress;
            return 1;
        }
    }

    // 9x
    {
        CONTEXT c;
        LDT_ENTRY ldt;

        memset(&c, 0, sizeof(c));
        c.ContextFlags = CONTEXT_SEGMENTS;

        if (!GetThreadContext(ht, &c))
            return 0;

        if (!GetThreadSelectorEntry(ht, c.SegFs, &ldt))
            return 0;

        *out = (DWORD)ldt.BaseLow | ((DWORD)ldt.HighWord.Bytes.BaseMid << 16) | ((DWORD)ldt.HighWord.Bytes.BaseHi << 24);
        return 1;
    }
}

void read_all_registers(char* out, int outsz) {
    CONTEXT c;
    char* p;
    int n;

    if (g_ctx.dbg.cached_g_reply_valid && g_ctx.dbg.cached_g_reply_tid == g_ctx.dbg.current_tid) {
        strcpy(out, g_ctx.dbg.cached_g_reply);
        return;
    }

    if (!get_context_for_current(&c)) {
        strcpy(out, "E01");
        return;
    }

    /*
       Register order:
       eax ebx ecx edx edi esi ebp esp eip eflags cs fs gs ss ds es
    */
    p = out;
    p = append_u32_le(p, c.Eax);
    p = append_u32_le(p, c.Ebx);
    p = append_u32_le(p, c.Ecx);
    p = append_u32_le(p, c.Edx);
    p = append_u32_le(p, c.Edi);
    p = append_u32_le(p, c.Esi);
    p = append_u32_le(p, c.Ebp);
    p = append_u32_le(p, c.Esp);
    p = append_u32_le(p, c.Eip);
    p = append_u32_le(p, c.EFlags);
    p = append_u32_le(p, c.SegCs);
    p = append_u32_le(p, c.SegFs);
    p = append_u32_le(p, c.SegGs);
    p = append_u32_le(p, c.SegSs);
    p = append_u32_le(p, c.SegDs);
    p = append_u32_le(p, c.SegEs);

    *p = 0;

    n = (int)(p - out);
    if (n < (int)sizeof(g_ctx.dbg.cached_g_reply)) {
        memcpy(g_ctx.dbg.cached_g_reply, out, n + 1);
        g_ctx.dbg.cached_g_reply_tid = g_ctx.dbg.current_tid;
        g_ctx.dbg.cached_g_reply_valid = 1;
    }
}

void read_one_register(const char* pkt, char* out, int outsz) {
    CONTEXT c;
    int n, ok;
    DWORD v;
    char* p = out;

    n = (int)strtoul(pkt + 1, NULL, 16);

    if (!get_context_for_current(&c)) {
        strcpy(out, "E01");
        return;
    }

    v = reg_by_index(&c, n, &ok);
    if (!ok) {
        strcpy(out, "xxxxxxxx");
        return;
    }

    p = append_u32_le(p, v);
    *p = 0;
}

void write_one_register(const char* pkt, char* out, int outsz) {
    CONTEXT c;
    int n;
    DWORD v = 0;
    const char* eq;
    const char* p;
    int i;

    (void)outsz;

    eq = strchr(pkt, '=');
    if (!eq) {
        strcpy(out, "E01");
        return;
    }

    n = (int)strtoul(pkt + 1, NULL, 16);

    p = eq + 1;
    for (i = 0; i < 4; ++i) {
        int hi, lo;
        if (!p[0] || !p[1]) {
            strcpy(out, "E01");
            return;
        }
        hi = hexval((unsigned char)p[0]);
        lo = hexval((unsigned char)p[1]);
        if (hi < 0 || lo < 0) {
            strcpy(out, "E01");
            return;
        }
        v |= ((DWORD)((hi << 4) | lo)) << (i * 8);
        p += 2;
    }

    if (!get_context_for_current(&c)) {
        strcpy(out, "E01");
        return;
    }

    if (!write_reg_by_index(&c, n, v)) {
        strcpy(out, "E01");
        return;
    }

    if (!set_context_for_current(&c)) {
        strcpy(out, "E01");
        return;
    }

    strcpy(out, "OK");
}

void add_thread(DWORD tid, HANDLE hThread) {
    if (g_ctx.dbg.thread_count >= MAX_THREADS) {
        if (hThread)
            CloseHandle(hThread);
        return;
    }

    g_ctx.dbg.threads[g_ctx.dbg.thread_count].tid = tid;
    g_ctx.dbg.threads[g_ctx.dbg.thread_count].hThread = hThread;
    g_ctx.dbg.thread_count++;

    if (g_ctx.dbg.current_tid == 0)
        g_ctx.dbg.current_tid = tid;
}

void remove_thread(DWORD tid) {
    int i;

    for (i = 0; i < g_ctx.dbg.thread_count; ++i) {
        if (g_ctx.dbg.threads[i].tid != tid)
            continue;

        if (g_ctx.dbg.threads[i].hThread)
            CloseHandle(g_ctx.dbg.threads[i].hThread);

        if (i != g_ctx.dbg.thread_count - 1)
            g_ctx.dbg.threads[i] = g_ctx.dbg.threads[g_ctx.dbg.thread_count - 1];

        g_ctx.dbg.thread_count--;
        memset(&g_ctx.dbg.threads[g_ctx.dbg.thread_count], 0, sizeof(g_ctx.dbg.threads[g_ctx.dbg.thread_count]));

        if (g_ctx.dbg.current_tid == tid)
            g_ctx.dbg.current_tid = g_ctx.dbg.thread_count > 0 ? g_ctx.dbg.threads[0].tid : 0;

        return;
    }
}

DWORD exception_to_signal(DWORD code) {
    switch (code) {
        case EXCEPTION_BREAKPOINT:
        case EXCEPTION_SINGLE_STEP:
            return 5; /* SIGTRAP */
        case EXCEPTION_ACCESS_VIOLATION:
            return 11; /* SIGSEGV */
        case EXCEPTION_ILLEGAL_INSTRUCTION:
            return 4; /* SIGILL */
        case EXCEPTION_INT_DIVIDE_BY_ZERO:
        case EXCEPTION_FLT_DIVIDE_BY_ZERO:
            return 8; /* SIGFPE */
        default:
            return 5;
    }
}

int insert_sw_breakpoint(DWORD addr, DWORD kind) {
    int idx;
    BYTE b;

    (void)kind;

    idx = find_bp_by_addr(addr);

    if (idx >= 0) {
        if (g_ctx.dbg.bps[idx].inserted)
            return 1;

        if (!write_debuggee_byte(addr, 0xCC))
            return 0;

        g_ctx.dbg.bps[idx].inserted = 1;
        g_ctx.dbg.inserted_bp_count++;
        return 1;
    }

    idx = alloc_bp_slot();
    if (idx < 0)
        return 0;

    if (!read_debuggee_byte(addr, &b))
        return 0;

    if (!write_debuggee_byte(addr, 0xCC))
        return 0;

    {
        BYTE check = 0;
        if (read_debuggee_byte(addr, &check))
            printf("[bp]: insert addr=0x%08lx orig=0x%02x readback=0x%02x\n", addr, b, check);
        else
            printf("[bp]: insert addr=0x%08lx orig=0x%02x readback=FAILED\n", addr, b);
    }

    g_ctx.dbg.bps[idx].used = 1;
    g_ctx.dbg.bps[idx].addr = addr;
    g_ctx.dbg.bps[idx].original_byte = b;
    g_ctx.dbg.bps[idx].inserted = 1;
    g_ctx.dbg.inserted_bp_count++;

    return 1;
}

int remove_sw_breakpoint(DWORD addr) {
    int idx;

    idx = find_bp_by_addr(addr);
    if (idx < 0) {
        return 1;
    }

    if (g_ctx.dbg.bps[idx].inserted) {
        if (!write_debuggee_byte(addr, g_ctx.dbg.bps[idx].original_byte))
            return 0;

        g_ctx.dbg.inserted_bp_count--;
    }

    memset(&g_ctx.dbg.bps[idx], 0, sizeof(g_ctx.dbg.bps[idx]));
    return 1;
}

/* ---- Hardware breakpoints and watchpoints (Z1, Z2, Z4) ----------------- */

static int hw_in_use(void) {
    int i;

    for (i = 0; i < HW_SLOTS; ++i)
        if (g_ctx.dbg.hw[i].used)
            return 1;
    return 0;
}

/* DR7 for the slots in use, but `skip` (-1: none). */
static DWORD dr7_for(int skip) {
    DWORD dr7 = 0;
    DWORD len_bits;
    int i;

    for (i = 0; i < HW_SLOTS; ++i) {
        if (!g_ctx.dbg.hw[i].used || i == skip)
            continue;
        len_bits = g_ctx.dbg.hw[i].len == 4 ? 3 : g_ctx.dbg.hw[i].len == 2 ? 1 : 0;
        dr7 |= (DWORD)1 << (i * 2);                                 /* L0-L3: enabled in this thread */
        dr7 |= ((DWORD)g_ctx.dbg.hw[i].type & 3) << (16 + i * 4);  /* R/W0-R/W3 */
        if (g_ctx.dbg.hw[i].type != 0)
            dr7 |= len_bits << (18 + i * 4); /* LEN0-LEN3: 0 for execute */
    }
    if (dr7)
        dr7 |= 0x100; /* LE */
    return dr7;
}

/* The slots into one thread's debug registers, but `skip` (-1: none). */
static int apply_hw_to_thread(HANDLE h, int skip) {
    CONTEXT c;

    if (!h)
        return 0;

    memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(h, &c))
        return 0;

    c.Dr0 = g_ctx.dbg.hw[0].used ? g_ctx.dbg.hw[0].addr : 0;
    c.Dr1 = g_ctx.dbg.hw[1].used ? g_ctx.dbg.hw[1].addr : 0;
    c.Dr2 = g_ctx.dbg.hw[2].used ? g_ctx.dbg.hw[2].addr : 0;
    c.Dr3 = g_ctx.dbg.hw[3].used ? g_ctx.dbg.hw[3].addr : 0;
    c.Dr7 = dr7_for(skip);
    return SetThreadContext(h, &c) != 0;
}

static int apply_hw_to_all(void) {
    int i;
    int ok = 1;

    for (i = 0; i < g_ctx.dbg.thread_count; ++i)
        if (!apply_hw_to_thread(g_ctx.dbg.threads[i].hThread, -1))
            ok = 0;
    return ok;
}

/* Which slot DR6 says stopped the thread (slot + 1; 0 none); DR6 is cleared. */
static int hw_slot_hit(HANDLE h) {
    CONTEXT c;
    int i;
    int hit = 0;

    if (!h)
        return 0;

    memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
    if (!GetThreadContext(h, &c))
        return 0;

    for (i = 0; i < HW_SLOTS && !hit; ++i)
        if ((c.Dr6 & ((DWORD)1 << i)) && g_ctx.dbg.hw[i].used)
            hit = i + 1;

    c.Dr6 = 0;
    SetThreadContext(h, &c);
    return hit;
}

int insert_hw_breakpoint(int type, DWORD addr, int len) {
    int i;
    int free_slot = -1;

    for (i = 0; i < HW_SLOTS; ++i) {
        if (g_ctx.dbg.hw[i].used && g_ctx.dbg.hw[i].type == type && g_ctx.dbg.hw[i].addr == addr && g_ctx.dbg.hw[i].len == len)
            return 1;
        if (!g_ctx.dbg.hw[i].used && free_slot < 0)
            free_slot = i;
    }
    if (free_slot < 0)
        return 0; /* all four in use */

    g_ctx.dbg.hw[free_slot].used = 1;
    g_ctx.dbg.hw[free_slot].type = type;
    g_ctx.dbg.hw[free_slot].addr = addr;
    g_ctx.dbg.hw[free_slot].len = len;

    if (!apply_hw_to_all()) {
        g_ctx.dbg.hw[free_slot].used = 0;
        apply_hw_to_all();
        return 0;
    }
    return 1;
}

int remove_hw_breakpoint(int type, DWORD addr, int len) {
    int i;

    for (i = 0; i < HW_SLOTS; ++i) {
        if (g_ctx.dbg.hw[i].used && g_ctx.dbg.hw[i].type == type && g_ctx.dbg.hw[i].addr == addr && g_ctx.dbg.hw[i].len == len) {
            g_ctx.dbg.hw[i].used = 0;
            apply_hw_to_all();
        }
    }
    return 1;
}

/*
   Continuing from an execute hit: it would hit again at once. The slot is
   left out of this thread's DR7 for one single step, then put back: it
   works on every Windows (the resume flag may not survive SetThreadContext
   on 9x). Returns 0 on failure, 1 with the step's event pending (to be
   continued as usual), 2 if something else stopped the program meanwhile.
*/
int step_off_hw_breakpoint(void) {
    int slot = g_ctx.dbg.last_hw_hit - 1;
    HANDLE h = find_thread(g_ctx.dbg.current_tid);
    DWORD tid = g_ctx.dbg.current_tid;
    struct held_threads held;
    int ok;

    if (slot < 0 || !g_ctx.dbg.hw[slot].used || g_ctx.dbg.hw[slot].type != 0 || !h)
        return 1;

    apply_hw_to_thread(h, slot);
    set_single_step_flag();
    hold_other_threads(tid, &held);

    if (!continue_pending_event(DBG_CONTINUE)) {
        release_held_threads(&held);
        return 0;
    }
    ok = wait_for_interesting_stop();
    release_held_threads(&held);
    if (!ok)
        return 0;

    clear_single_step_flag_of(tid);
    apply_hw_to_thread(h, -1);

    if (g_ctx.dbg.last_event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
        g_ctx.dbg.last_event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_SINGLE_STEP ||
        g_ctx.dbg.last_event.dwThreadId != tid || g_ctx.dbg.last_hw_hit)
        return 2;

    return 1;
}

void read_memory_packet(const char* pkt, char* out, int outsz) {
    DWORD addr;
    DWORD len;
    const char* comma;
    BYTE buf[MAX_MEMORY_XFER];
    SIZE_T got = 0;
    DWORD i;
    char* p = out;

    comma = strchr(pkt, ',');
    if (!comma) {
        strcpy(out, "E22");
        return;
    }

    addr = strtoul(pkt + 1, NULL, 16);
    len = strtoul(comma + 1, NULL, 16);

    if (len > sizeof(buf))
        len = sizeof(buf);

    if (!ReadProcessMemory(g_ctx.dbg.process_handle, (LPCVOID)addr, buf, len, &got)) {
        strcpy(out, "E14");
        return;
    }

    patch_breakpoints_out_of_memory_read(addr, buf, (DWORD)got);

    for (i = 0; i < got && (p + 2) < (out + outsz); ++i)
        p = append_hex_byte(p, buf[i]);

    *p = '\0';
}

void write_memory_packet(const char* pkt, char* out, int outsz) {
    DWORD addr;
    DWORD len;
    const char* comma;
    const char* colon;
    const char* hex;
    BYTE buf[MAX_MEMORY_XFER];
    SIZE_T written = 0;
    DWORD i;

    (void)outsz;

    comma = strchr(pkt, ',');
    if (!comma) {
        strcpy(out, "E22");
        return;
    }

    colon = strchr(comma + 1, ':');
    if (!colon) {
        strcpy(out, "E22");
        return;
    }

    addr = strtoul(pkt + 1, NULL, 16);
    len = strtoul(comma + 1, NULL, 16);

    if (len == 0) {
        strcpy(out, "OK");
        return;
    }

    if (len > sizeof(buf)) {
        strcpy(out, "E22");
        return;
    }

    hex = colon + 1;
    for (i = 0; i < len; ++i) {
        int hi, lo;
        if (!hex[0] || !hex[1]) {
            strcpy(out, "E22");
            return;
        }
        hi = hexval((unsigned char)hex[0]);
        lo = hexval((unsigned char)hex[1]);
        if (hi < 0 || lo < 0) {
            strcpy(out, "E22");
            return;
        }
        buf[i] = (BYTE)((hi << 4) | lo);
        hex += 2;
    }

    if (!WriteProcessMemory(g_ctx.dbg.process_handle, (LPVOID)addr, buf, len, &written) || written != len) {
        strcpy(out, "E14");
        return;
    }

    maybe_flush_icache((LPCVOID)addr, len);

    strcpy(out, "OK");
}

int read_debuggee_byte(DWORD addr, BYTE* out) {
    SIZE_T got = 0;

    if (!ReadProcessMemory(g_ctx.dbg.process_handle, (LPCVOID)addr, out, 1, &got))
        return 0;

    return got == 1;
}

int write_debuggee_byte(DWORD addr, BYTE value) {
    SIZE_T written = 0;

    if (!WriteProcessMemory(g_ctx.dbg.process_handle, (LPVOID)addr, &value, 1, &written))
        return 0;

    if (written != 1)
        return 0;

    maybe_flush_icache((LPCVOID)addr, 1);

    return 1;
}

int find_bp_by_addr(DWORD addr) {
    int i;

    for (i = 0; i < MAX_BREAKPOINTS; ++i) {
        if (g_ctx.dbg.bps[i].used && g_ctx.dbg.bps[i].addr == addr) {
            printf("Found breakpoint slot %d for address 0x%08lx\n", i, addr);
            return i;
        }
    }

    return -1;
}

int alloc_bp_slot(void) {
    int i;

    for (i = 0; i < MAX_BREAKPOINTS; ++i) {
        if (!g_ctx.dbg.bps[i].used)
            return i;
    }

    return -1;
}

DWORD reg_by_index(CONTEXT* c, int n, int* ok) {
    *ok = 1;

    switch (n) {
        case 0:
            return c->Eax;
        case 1:
            return c->Ebx;
        case 2:
            return c->Ecx;
        case 3:
            return c->Edx;
        case 4:
            return c->Edi;
        case 5:
            return c->Esi;
        case 6:
            return c->Ebp;
        case 7:
            return c->Esp;
        case 8:
            return c->Eip;
        case 9:
            return c->EFlags;
        case 10:
            return c->SegCs;
        case 11:
            return c->SegFs;
        case 12:
            return c->SegGs;
        case 13:
            return c->SegSs;
        case 14:
            return c->SegDs;
        case 15:
            return c->SegEs;
        default:
            *ok = 0;
            return 0;
    }
}

int write_reg_by_index(CONTEXT* c, int n, DWORD v) {
    switch (n) {
        case 0:
            c->Eax = v;
            return 1;
        case 1:
            c->Ebx = v;
            return 1;
        case 2:
            c->Ecx = v;
            return 1;
        case 3:
            c->Edx = v;
            return 1;
        case 4:
            c->Edi = v;
            return 1;
        case 5:
            c->Esi = v;
            return 1;
        case 6:
            c->Ebp = v;
            return 1;
        case 7:
            c->Esp = v;
            return 1;
        case 8:
            c->Eip = v;
            return 1;
        case 9:
            c->EFlags = v;
            return 1;
        case 10:
            c->SegCs = v;
            return 1;
        case 11:
            c->SegFs = v;
            return 1;
        case 12:
            c->SegGs = v;
            return 1;
        case 13:
            c->SegSs = v;
            return 1;
        case 14:
            c->SegDs = v;
            return 1;
        case 15:
            c->SegEs = v;
            return 1;
        default:
            return 0;
    }
}

typedef BOOL(WINAPI* PFN_FLUSH_INSTRUCTION_CACHE)(HANDLE, LPCVOID, SIZE_T);
void maybe_flush_icache(LPCVOID addr, SIZE_T len) {
    HMODULE k32;
    PFN_FLUSH_INSTRUCTION_CACHE pFlush;

    k32 = GetModuleHandle("KERNEL32.DLL");
    if (!k32)
        return;

    pFlush = (PFN_FLUSH_INSTRUCTION_CACHE)GetProcAddress(k32, "FlushInstructionCache");

    if (pFlush)
        pFlush(g_ctx.dbg.process_handle, addr, len);
}

void set_single_step_flag(void) {
    CONTEXT c;

    if (get_context_for_current(&c)) {
        c.EFlags |= 0x100; /* x86 trap flag */
        set_context_for_current(&c);
    }
}

/*
   After a step: the trap flag off the thread that was stepped. Not the
   thread of the event that ended the wait: that can be another thread's
   (a breakpoint, a new thread, a DLL load), and the stepped thread would
   keep its trap flag and stop on its own later, unasked.
*/
void clear_single_step_flag_of(DWORD tid) {
    CONTEXT c;
    HANDLE h = find_thread(tid);

    /* That thread's own step stopped it: the flag is already off. */
    if (g_ctx.dbg.last_event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
        g_ctx.dbg.last_event.u.Exception.ExceptionRecord.ExceptionCode == EXCEPTION_SINGLE_STEP &&
        g_ctx.dbg.last_event.dwThreadId == tid) {
        return;
    }

    if (!h)
        return; /* gone */

    memset(&c, 0, sizeof(c));
    c.ContextFlags = CONTEXT_CONTROL;
    if (GetThreadContext(h, &c) && (c.EFlags & 0x100)) {
        c.EFlags &= ~0x100;
        SetThreadContext(h, &c);
        invalidate_thread_caches();
    }
}

DWORD continue_status(int pass) {
    if (pass && g_ctx.dbg.have_pending_event && g_ctx.dbg.last_event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT &&
        !g_ctx.dbg.last_stop_was_breakpoint)
        return DBG_EXCEPTION_NOT_HANDLED;

    return DBG_CONTINUE;
}

int step_over_breakpoint_for_continue(DWORD status) {
    int idx;
    int ok;
    DWORD stepping_tid = g_ctx.dbg.current_tid;
    struct held_threads held;

    idx = find_bp_at_current_eip();
    if (idx < 0) {
        if (!continue_pending_event(status))
            return 0;

        return 1;
    }

    if (!ensure_bp_temporarily_removed(idx))
        return 0;

    set_single_step_flag();
    hold_other_threads(stepping_tid, &held);

    if (!continue_pending_event(DBG_CONTINUE)) {
        release_held_threads(&held);
        return 0;
    }

    ok = wait_for_interesting_stop();
    release_held_threads(&held);
    if (!ok)
        return 0;

    clear_single_step_flag_of(stepping_tid);

    /*
       Expected stop: EXCEPTION_SINGLE_STEP.
       If something else happened, report it to the frontend instead
       of swallowing it.
    */
    if (g_ctx.dbg.last_event.dwDebugEventCode != EXCEPTION_DEBUG_EVENT ||
        g_ctx.dbg.last_event.u.Exception.ExceptionRecord.ExceptionCode != EXCEPTION_SINGLE_STEP) {
        reinsert_bp(idx);
        return 2; /* real stop happened */
    }

    if (!reinsert_bp(idx))
        return 0;

    /*
       Swallow the internal single-step event.
       The caller will continue again and wait for a real stop.
    */
    if (!continue_pending_event(DBG_CONTINUE))
        return 0;

    return 1;
}

int step_once_for_frontend(char* reply, int replysz, DWORD status) {
    int idx;
    HANDLE stepping = find_thread(g_ctx.dbg.current_tid);
    DWORD stepping_tid = g_ctx.dbg.current_tid;
    int hw_slot = -1;
    struct held_threads held;
    int ok;

    if (g_ctx.dbg.last_hw_hit && g_ctx.dbg.hw[g_ctx.dbg.last_hw_hit - 1].type == 0)
        hw_slot = g_ctx.dbg.last_hw_hit - 1;

    if (g_ctx.dbg.process_exited) {
        make_stop_reply(reply, replysz);
        return 1;
    }

    idx = find_bp_at_current_eip();

    if (idx >= 0) {
        if (!ensure_bp_temporarily_removed(idx)) {
            strcpy(reply, "E01");
            return 1;
        }
    }

    if (hw_slot >= 0)
        apply_hw_to_thread(find_thread(g_ctx.dbg.current_tid), hw_slot); /* off the execute hit it stands on */

    set_single_step_flag();
    held.count = 0;
    if (idx >= 0 || hw_slot >= 0)
        hold_other_threads(stepping_tid, &held); /* off a breakpoint: the others wait (before an interrupt's resume) */
    leave_suspended(); /* stopped by an interrupt: the threads go again, the trap flag set first */

    if (!continue_pending_event(idx >= 0 ? DBG_CONTINUE : status)) {
        release_held_threads(&held);
        strcpy(reply, "E01");
        return 1;
    }

    ok = wait_for_interesting_stop();
    release_held_threads(&held);
    if (!ok) {
        strcpy(reply, "E02");
        return 1;
    }

    clear_single_step_flag_of(stepping_tid);

    if (hw_slot >= 0)
        apply_hw_to_thread(stepping, -1);

    if (idx >= 0)
        reinsert_bp(idx);

    make_stop_reply(reply, replysz);
    return 1;
}

void add_or_update_module(DWORD base, DWORD size, const char* path) {
    int i;
    int idx = -1;

    for (i = 0; i < g_ctx.mod.mod_count; ++i) {
        if (g_ctx.mod.mods[i].base == base) {
            idx = i;
            break;
        }
    }

    if (idx < 0) {
        if (g_ctx.mod.mod_count >= MAX_MODULES)
            return;

        idx = g_ctx.mod.mod_count++;
        memset(&g_ctx.mod.mods[idx], 0, sizeof(g_ctx.mod.mods[idx]));
    }

    g_ctx.mod.mods[idx].base = base;
    g_ctx.mod.mods[idx].size = size ? size : 0x1000;

    if (path && path[0]) {
        strncpy(g_ctx.mod.mods[idx].path, path, MAX_MODULE_PATH - 1);
        g_ctx.mod.mods[idx].path[MAX_MODULE_PATH - 1] = '\0';
    }

    populate_module_sections_from_pe(&g_ctx.mod.mods[idx]);

    // printf("[modules]: module base=0x%08lx sections=%d path=%s\n",
    //        g_ctx.mod.mods[idx].base,
    //        g_ctx.mod.mods[idx].section_count,
    //        g_ctx.mod.mods[idx].path);
}

void make_bn_maps_path(const char* win_path, char* out, int outsz) {
    int i, j;

    if (!win_path || !win_path[0]) {
        strncpy(out, "/unknown", outsz - 1);
        out[outsz - 1] = 0;
        return;
    }

    /*
       Binary Ninja's GDB adapter expects the maps path field to begin
       with '/', so turn:

           C:\WINDOWS\SYSTEM32\KERNEL32.DLL

       into:

           /C:/WINDOWS/SYSTEM32/KERNEL32.DLL
    */
    j = 0;

    if (j < outsz - 1)
        out[j++] = '/';

    for (i = 0; win_path[i] && j < outsz - 1; ++i) {
        char c = win_path[i];

        if (c == '\\')
            c = '/';

        out[j++] = c;
    }

    out[j] = 0;
}

int refresh_modules_from_toolhelp(void);
int refresh_modules_from_peb(void);
int refresh_modules(void);
void build_proc_maps(void) {
    int i;
    char* p = g_ctx.mod.maps_buf;
    char* end = g_ctx.mod.maps_buf + sizeof(g_ctx.mod.maps_buf);

    if (g_ctx.mod.modules_changed) {
        refresh_modules();
        g_ctx.mod.modules_changed = 0;
    }

    for (i = 0; i < g_ctx.mod.mod_count; ++i) {
        DWORD start = g_ctx.mod.mods[i].base;
        DWORD finish = g_ctx.mod.mods[i].base + g_ctx.mod.mods[i].size;
        char maps_path[512];

        if (p >= end - 512)
            break;

        make_bn_maps_path(g_ctx.mod.mods[i].path, maps_path, sizeof(maps_path));

        p += sprintf(p, "%08lx-%08lx r-xp 00000000 00:00 0 %s\n", start, finish, maps_path);
    }

    g_ctx.mod.maps_len = (int)(p - g_ctx.mod.maps_buf);

    printf("[modules]: generated /proc/maps:\n%.*s\n", g_ctx.mod.maps_len, g_ctx.mod.maps_buf);
}

int refresh_modules_from_toolhelp(void) {
    HANDLE snap;
    MODULEENTRY32 me;

    g_ctx.mod.mod_count = 0;

    snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, g_ctx.dbg.process_id);
    if (snap == INVALID_HANDLE_VALUE) {
        printf("[modules]: CreateToolhelp32Snapshot failed: %lu\n", GetLastError());
        return 0;
    }

    memset(&me, 0, sizeof(me));
    me.dwSize = sizeof(me);

    if (!Module32First(snap, &me)) {
        printf("[modules]: Module32First failed: %lu\n", GetLastError());
        CloseHandle(snap);
        return 0;
    }

    do {
        /*
            MODULEENTRY32:
              modBaseAddr = base
              modBaseSize = image size
              szExePath   = path
              szModule    = short name
        */
        add_or_update_module((DWORD)me.modBaseAddr, (DWORD)me.modBaseSize, me.szExePath[0] ? me.szExePath : me.szModule);

        me.dwSize = sizeof(me);
    } while (Module32Next(snap, &me));

    CloseHandle(snap);
    return 1;
}

typedef LONG(WINAPI* PFN_NtQueryInformationProcess)(HANDLE ProcessHandle, ULONG ProcessInformationClass, PVOID ProcessInformation,
                                                    ULONG ProcessInformationLength, ULONG* ReturnLength);

typedef struct _PROCESS_BASIC_INFO_32 {
    LONG ExitStatus;
    PVOID PebBaseAddress;
    DWORD AffinityMask;
    LONG BasePriority;
    DWORD UniqueProcessId;
    DWORD InheritedFromUniqueProcessId;
} PROCESS_BASIC_INFO_32;

#define ProcessBasicInformationClass 0

#define PEB_OFF_LDR 0x0C
#define LDR_OFF_INLOADORDER 0x0C
#define LDRE_OFF_DLLBASE 0x18
#define LDRE_OFF_SIZEOFIMAGE 0x20
#define LDRE_OFF_FULLNAME_LEN 0x24
#define LDRE_OFF_FULLNAME_BUF 0x28

static int read_remote(DWORD addr, void* buf, DWORD size) {
    SIZE_T got = 0;

    if (!ReadProcessMemory(g_ctx.dbg.process_handle, (LPCVOID)addr, buf, size, &got))
        return 0;

    return got == size;
}

int refresh_modules_from_peb(void) {
    static PFN_NtQueryInformationProcess pNtQIP = NULL;
    static int resolved = 0;
    PROCESS_BASIC_INFO_32 pbi;
    DWORD peb;
    DWORD ldr;
    DWORD head;
    DWORD flink;
    DWORD entry;
    int guard;
    LONG status;

    g_ctx.mod.mod_count = 0;

    if (!resolved) {
        HMODULE ntdll = GetModuleHandleA("ntdll.dll");

        if (!ntdll)
            ntdll = LoadLibraryA("ntdll.dll");

        if (ntdll)
            pNtQIP = (PFN_NtQueryInformationProcess)GetProcAddress(ntdll, "NtQueryInformationProcess");

        resolved = 1;
    }

    if (!pNtQIP) {
        fprintf(stderr, "[modules]: NtQueryInformationProcess unavailable\n");
        return 0;
    }

    memset(&pbi, 0, sizeof(pbi));
    status = pNtQIP(g_ctx.dbg.process_handle, ProcessBasicInformationClass, &pbi, sizeof(pbi), NULL);
    if (status < 0 || pbi.PebBaseAddress == NULL) {
        printf("[modules]: NtQueryInformationProcess failed status=0x%08lx\n", (DWORD)status);
        return 0;
    }

    peb = (DWORD)pbi.PebBaseAddress;

    if (!read_remote(peb + PEB_OFF_LDR, &ldr, sizeof(ldr)) || ldr == 0) {
        printf("[modules]: failed to read PEB.Ldr\n");
        return 0;
    }

    head = ldr + LDR_OFF_INLOADORDER;
    if (!read_remote(head, &flink, sizeof(flink))) {
        printf("[modules]: failed to read module list head\n");
        return 0;
    }

    guard = 0;
    while (flink != head && guard < MAX_MODULES * 2) {
        DWORD dllbase = 0;
        DWORD imgsize = 0;
        USHORT namelen = 0;
        DWORD namebuf = 0;
        WCHAR wpath[MAX_MODULE_PATH];
        char apath[MAX_MODULE_PATH];
        DWORD toread;

        ++guard;
        entry = flink;

        if (!read_remote(entry + 0x00, &flink, sizeof(flink)))
            break;

        read_remote(entry + LDRE_OFF_DLLBASE, &dllbase, sizeof(dllbase));
        read_remote(entry + LDRE_OFF_SIZEOFIMAGE, &imgsize, sizeof(imgsize));
        read_remote(entry + LDRE_OFF_FULLNAME_LEN, &namelen, sizeof(namelen));
        read_remote(entry + LDRE_OFF_FULLNAME_BUF, &namebuf, sizeof(namebuf));

        if (dllbase == 0)
            continue;

        apath[0] = '\0';

        toread = namelen;
        if (toread > sizeof(wpath) - sizeof(WCHAR))
            toread = sizeof(wpath) - sizeof(WCHAR);

        if (namebuf && toread && read_remote(namebuf, wpath, toread)) {
            int wchars = (int)(toread / sizeof(WCHAR));
            int k;

            if (wchars > (int)sizeof(apath) - 1)
                wchars = (int)sizeof(apath) - 1;

            for (k = 0; k < wchars; ++k) {
                WCHAR wc = wpath[k];
                apath[k] = (wc != 0 && wc < 0x100) ? (char)wc : '?';
            }
            apath[wchars] = '\0';
        }

        printf("[modules]: peb module base=0x%08lx size=0x%08lx path=%s\n", dllbase, imgsize, apath);
        add_or_update_module(dllbase, imgsize, apath);
    }

    printf("[modules]: PEB walk complete count=%d\n", g_ctx.mod.mod_count);
    fflush(stdout);
    return 1;
}

/*
   A DLL from its load event: its base, its size from the PE header in
   memory, and its path from lpImageName (a pointer to a pointer to the name,
   Unicode or not; NULL for some, and then the path is left empty).
*/
static void remember_loaded_dll(const LOAD_DLL_DEBUG_INFO* d) {
    DWORD base = (DWORD)d->lpBaseOfDll;
    DWORD name = 0;
    DWORD pe = 0;
    DWORD size = 0;
    char path[MAX_MODULE_PATH];
    int i;
    int slot = -1;

    path[0] = '\0';
    if (d->lpImageName && read_remote((DWORD)d->lpImageName, &name, sizeof(name)) && name) {
        for (i = 0; i < MAX_MODULE_PATH - 1; ++i) {
            WORD c = 0;
            if (d->fUnicode) {
                if (!read_remote(name + 2 * i, &c, 2))
                    break;
            } else {
                BYTE b = 0;
                if (!read_remote(name + i, &b, 1))
                    break;
                c = b;
            }
            if (c == 0)
                break;
            path[i] = (char)(c < 0x100 ? c : '?');
            path[i + 1] = '\0';
        }
    }
    if (read_remote(base + 0x3C, &pe, sizeof(pe)))
        read_remote(base + pe + 0x50, &size, sizeof(size)); /* SizeOfImage */

    /* Loaded again where one was unloaded: listed again. */
    for (i = 0; i < g_ctx.mod.unloaded_count; ++i)
        if (g_ctx.mod.unloaded[i] == base)
            g_ctx.mod.unloaded[i--] = g_ctx.mod.unloaded[--g_ctx.mod.unloaded_count];

    for (i = 0; i < g_ctx.mod.evmod_count; ++i)
        if (g_ctx.mod.evmods[i].base == base)
            slot = i;
    if (slot < 0) {
        if (g_ctx.mod.evmod_count >= MAX_EVENT_MODULES)
            return;
        slot = g_ctx.mod.evmod_count++;
    }
    g_ctx.mod.evmods[slot].base = base;
    g_ctx.mod.evmods[slot].size = size;
    strncpy(g_ctx.mod.evmods[slot].path, path, MAX_MODULE_PATH - 1);
    g_ctx.mod.evmods[slot].path[MAX_MODULE_PATH - 1] = '\0';
}

/*
   OutputDebugString's text, as the protocol's console output: an "O<hex>"
   packet, sent while the client waits for a stop reply. Up to 1024
   characters; Unicode ones above 0xFF become '?'.
*/
static void send_debug_string(const OUTPUT_DEBUG_STRING_INFO* d) {
    unsigned char raw[2048];
    char text[1024];
    char packet[1 + 2 * sizeof(text) + 1];
    char* p;
    DWORD addr = (DWORD)d->lpDebugStringData;
    int width = d->fUnicode ? 2 : 1;
    int len = d->nDebugStringLength;
    int n = 0;
    int i;

    if (len > (int)sizeof(text))
        len = (int)sizeof(text);
    if (len <= 0 || !addr)
        return;

    /* In one read; a byte at a time if the string ends at an unreadable page. */
    if (!read_remote(addr, raw, (DWORD)(len * width))) {
        for (i = 0; i < len * width; ++i)
            if (!read_remote(addr + i, &raw[i], 1))
                break;
        len = i / width;
    }

    for (i = 0; i < len; ++i) {
        unsigned int c = width == 2 ? (unsigned int)(raw[2 * i] | raw[2 * i + 1] << 8) : raw[i];
        if (c == 0)
            break;
        text[n++] = (char)(c < 0x100 ? c : '?');
    }
    if (n == 0)
        return;

    packet[0] = 'O';
    p = packet + 1;
    for (i = 0; i < n; ++i)
        p = append_hex_byte(p, (unsigned char)text[i]);
    *p = '\0';
    send_packet_len(packet, (int)(p - packet));
}

static void forget_unloaded_dll(DWORD base) {
    int i;

    for (i = 0; i < g_ctx.mod.evmod_count; ++i) {
        if (g_ctx.mod.evmods[i].base == base) {
            g_ctx.mod.evmods[i] = g_ctx.mod.evmods[--g_ctx.mod.evmod_count];
            break;
        }
    }

    /* Left out of the list from now on, until something loads there again. */
    for (i = 0; i < g_ctx.mod.unloaded_count; ++i)
        if (g_ctx.mod.unloaded[i] == base)
            return;
    if (g_ctx.mod.unloaded_count < MAX_EVENT_MODULES)
        g_ctx.mod.unloaded[g_ctx.mod.unloaded_count++] = base;
}

int refresh_modules(void) {
    static int is_nt = -1;
    int r;
    int i, j, known;

    if (is_nt < 0) {
        is_nt = (GetVersion() & 0x80000000UL) == 0;
    }

    r = is_nt ? refresh_modules_from_peb() : refresh_modules_from_toolhelp();

    /* Windows 9x's Toolhelp still lists a DLL at its unload event: left out. */
    for (j = 0; j < g_ctx.mod.mod_count; ++j) {
        for (i = 0; i < g_ctx.mod.unloaded_count; ++i) {
            if (g_ctx.mod.mods[j].base == g_ctx.mod.unloaded[i]) {
                g_ctx.mod.mods[j--] = g_ctx.mod.mods[--g_ctx.mod.mod_count];
                break;
            }
        }
    }

    /* The DLLs the load events reported that the list does not have yet. */
    for (i = 0; i < g_ctx.mod.evmod_count; ++i) {
        known = 0;
        for (j = 0; j < g_ctx.mod.mod_count; ++j)
            if (g_ctx.mod.mods[j].base == g_ctx.mod.evmods[i].base)
                known = 1;
        if (!known && g_ctx.mod.evmods[i].path[0])
            add_or_update_module(g_ctx.mod.evmods[i].base, g_ctx.mod.evmods[i].size, g_ctx.mod.evmods[i].path);
    }
    return r;
}

const char* find_module_path_for_addr(DWORD addr);

int handle_qxfer_exec_file(const char* pkt, char* reply, int replysz) {
    const char* prefix = "qXfer:exec-file:read:";
    const char* p;
    const char* annex;
    char annex_buf[64];
    char* endptr;
    unsigned long offset;
    unsigned long length;
    unsigned long n;
    unsigned long path_len;
    const char* path;

    if (strncmp(pkt, prefix, strlen(prefix)) != 0) {
        reply[0] = '\0';
        return 1;
    }

    /*
        Format:
            qXfer:exec-file:read:annex:offset,length

        Common:
            qXfer:exec-file:read::0,2001e

        With pid annex:
            qXfer:exec-file:read:50e0:0,2001e
    */
    p = pkt + strlen(prefix);

    annex = p;
    p = strchr(annex, ':');
    if (!p) {
        strcpy(reply, "E22");
        return 1;
    }

    if ((p - annex) >= sizeof(annex_buf)) {
        strcpy(reply, "E22");
        return 1;
    }

    memcpy(annex_buf, annex, p - annex);
    annex_buf[p - annex] = 0;

    /*
        For a single-process stub:
          empty annex -> current process
          pid annex   -> accept only our pid, or ignore and return current
    */
    if (annex_buf[0] != '\0') {
        unsigned long requested_pid = strtoul(annex_buf, NULL, 16);

        if (requested_pid != 0 && requested_pid != g_ctx.dbg.process_id) {
            /*
                Unknown process.
                Empty response means unsupported/no data.
            */
            reply[0] = '\0';
            return 1;
        }
    }

    p++; /* now points at offset,length */

    offset = strtoul(p, &endptr, 16);
    if (*endptr != ',') {
        strcpy(reply, "E22");
        return 1;
    }

    length = strtoul(endptr + 1, NULL, 16);

    /*
        The main module's path as the module list has it, the same file the
        library list names: exec_file is only the command line's first word
        made full, which lacks ".exe" when it was typed without, and is in the
        wrong folder when the program was found on the PATH.
    */
    path = g_ctx.mod.exec_file;
    if (g_ctx.mod.main_module_base) {
        const char* real = find_module_path_for_addr(g_ctx.mod.main_module_base);
        if (real && real[0])
            path = real;
    }

    path_len = (unsigned long)strlen(path);

    if (offset >= path_len) {
        strcpy(reply, "l");
        return 1;
    }

    n = path_len - offset;

    if (n > length)
        n = length;

    if (n > (unsigned long)(replysz - 2))
        n = replysz - 2;

    reply[0] = ((offset + n) >= path_len) ? 'l' : 'm';
    memcpy(reply + 1, path + offset, n);
    reply[1 + n] = '\0';

    return 1;
}

void build_libraries_xml(void) {
    int i, j;
    char* p = g_ctx.mod.libraries_xml;
    char* end = g_ctx.mod.libraries_xml + sizeof(g_ctx.mod.libraries_xml);

    refresh_modules();

    p += sprintf(p, "<library-list>");

    for (i = 0; i < g_ctx.mod.mod_count; ++i) {
        char module_path[512];

        if (p >= end - 512)
            break;

        /*
           The Windows path as it is, as qXfer:exec-file gives the main module's:
           IDA lists the program once only when the two names match (on 9x it
           cannot find the program's base itself, having no PEB).
        */
        strncpy(module_path, g_ctx.mod.mods[i].path, sizeof(module_path) - 1);
        module_path[sizeof(module_path) - 1] = '\0';

        p += sprintf(p, "<library name=\"");
        xml_escape_append(&p, end, module_path);
        p += sprintf(p, "\">");

        /* Each section's VA, in PE order, as GDB and IDA read the list. */
        for (j = 0; j < g_ctx.mod.mods[i].section_count; ++j) {
            if (p >= end - 64)
                break;

            p += sprintf(p, "<section address=\"0x%08lx\"/>", g_ctx.mod.mods[i].section_va[j]);
        }

        p += sprintf(p, "</library>");
    }

    p += sprintf(p, "</library-list>");

    g_ctx.mod.libraries_xml_len = (int)(p - g_ctx.mod.libraries_xml);
}

void build_regions(void) {
    char* p = g_ctx.mod.regions;
    char* end = g_ctx.mod.regions + sizeof(g_ctx.mod.regions);
    MEMORY_BASIC_INFORMATION mbi;
    DWORD addr = 0;
    DWORD next;
    int refused = 0;
    char perms[4];
    int i;

    refresh_modules();

    while (p < end - 1024) {
        if (VirtualQueryEx(g_ctx.dbg.process_handle, (LPCVOID)addr, &mbi, sizeof(mbi)) == 0) {
            if (++refused >= 16)
                break;
            next = (addr + 0x10000) & ~(DWORD)0xFFFF;
            if (next <= addr)
                break;
            addr = next;
            continue;
        }
        refused = 0;

        if (mbi.State != MEM_FREE) {
            const char* state = mbi.State == MEM_COMMIT ? "commit" : "reserve";
            const char* type = mbi.Type == MEM_IMAGE     ? "image"
                               : mbi.Type == MEM_MAPPED  ? "mapped"
                               : mbi.Type == MEM_PRIVATE ? "private"
                                                         : "unknown";
            DWORD base = (DWORD)mbi.BaseAddress;
            DWORD protect = mbi.State == MEM_COMMIT ? mbi.Protect : 0;

            protect_to_permissions(protect, perms);
            p += sprintf(p, "start:%lx;size:%lx;allocation:%lx;state:%s;type:%s;permissions:%s;protect:%lx;", base,
                         (DWORD)mbi.RegionSize, (DWORD)mbi.AllocationBase, state, type, perms, protect);

            for (i = 0; i < g_ctx.mod.mod_count; ++i) {
                if (base >= g_ctx.mod.mods[i].base && base < g_ctx.mod.mods[i].base + g_ctx.mod.mods[i].size &&
                    g_ctx.mod.mods[i].path[0]) {
                    p += sprintf(p, "name:");
                    p = append_hex_string(p, g_ctx.mod.mods[i].path);
                    *p++ = ';';
                    break;
                }
            }
            *p++ = '\n';
        }

        next = (DWORD)mbi.BaseAddress + (DWORD)mbi.RegionSize;
        if (next <= addr)
            break; /* the top of the address space */
        addr = next;
    }

    *p = '\0';
    g_ctx.mod.regions_len = (int)(p - g_ctx.mod.regions);
}

const char* find_module_path_for_addr(DWORD addr) {
    int i;

    refresh_modules();

    for (i = 0; i < g_ctx.mod.mod_count; ++i) {
        DWORD start = g_ctx.mod.mods[i].base;
        DWORD end = g_ctx.mod.mods[i].base + g_ctx.mod.mods[i].size;

        if (addr >= start && addr < end)
            return g_ctx.mod.mods[i].path;
    }

    return NULL;
}

void patch_breakpoints_out_of_memory_read(DWORD addr, BYTE* buf, DWORD len) {
    int i;
    int remaining;

    if (g_ctx.dbg.inserted_bp_count == 0)
        return;

    remaining = g_ctx.dbg.inserted_bp_count;

    for (i = 0; i < MAX_BREAKPOINTS && remaining > 0; ++i) {
        DWORD off;

        if (!g_ctx.dbg.bps[i].used || !g_ctx.dbg.bps[i].inserted)
            continue;

        remaining--;

        if (g_ctx.dbg.bps[i].addr < addr)
            continue;

        off = g_ctx.dbg.bps[i].addr - addr;

        if (off < len)
            buf[off] = g_ctx.dbg.bps[i].original_byte;
    }
}

DWORD get_first_section_rva_from_file(const char* path) {
    HANDLE h;
    DWORD got;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS32 nt;
    IMAGE_SECTION_HEADER sh;
    LONG nt_off;

    h = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (h == INVALID_HANDLE_VALUE)
        return 0x1000;

    if (!ReadFile(h, &dos, sizeof(dos), &got, NULL) || got != sizeof(dos)) {
        CloseHandle(h);
        return 0x1000;
    }

    if (dos.e_magic != IMAGE_DOS_SIGNATURE) {
        CloseHandle(h);
        return 0x1000;
    }

    nt_off = dos.e_lfanew;
    SetFilePointer(h, nt_off, NULL, FILE_BEGIN);

    if (!ReadFile(h, &nt, sizeof(nt), &got, NULL) || got != sizeof(nt)) {
        CloseHandle(h);
        return 0x1000;
    }

    if (nt.Signature != IMAGE_NT_SIGNATURE || nt.FileHeader.NumberOfSections == 0) {
        CloseHandle(h);
        return 0x1000;
    }

    /*
        Move to first section header.
    */
    SetFilePointer(h, nt_off + FIELD_OFFSET(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader, NULL,
                   FILE_BEGIN);

    if (!ReadFile(h, &sh, sizeof(sh), &got, NULL) || got != sizeof(sh)) {
        CloseHandle(h);
        return 0x1000;
    }

    CloseHandle(h);

    return sh.VirtualAddress ? sh.VirtualAddress : 0x1000;
}

void populate_module_sections_from_pe(struct modules* m) {
    HANDLE h;
    DWORD got;
    IMAGE_DOS_HEADER dos;
    IMAGE_NT_HEADERS32 nt;
    IMAGE_SECTION_HEADER sh;
    DWORD i;
    LONG sec_off;

    /*
       The library list gives each module's sections in PE order, as GDB and IDA
       read it: the first address is the first section's (.text, usually), never
       the module base. A header entry first made them see every module rebased
       by -0x1000 (LLDB wanted it, but LLDB is not a supported client).
    */
    m->section_count = 0;

    h = CreateFileA(m->path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);

    if (h == INVALID_HANDLE_VALUE) {
        printf("[modules]: failed to open module file %s (%lu)\n", m->path, GetLastError());
        goto guess;
    }

    if (!ReadFile(h, &dos, sizeof(dos), &got, NULL) || got != sizeof(dos))
        goto done;

    if (dos.e_magic != IMAGE_DOS_SIGNATURE)
        goto done;

    SetFilePointer(h, dos.e_lfanew, NULL, FILE_BEGIN);

    if (!ReadFile(h, &nt, sizeof(nt), &got, NULL) || got != sizeof(nt))
        goto done;

    if (nt.Signature != IMAGE_NT_SIGNATURE)
        goto done;

    sec_off = dos.e_lfanew + FIELD_OFFSET(IMAGE_NT_HEADERS32, OptionalHeader) + nt.FileHeader.SizeOfOptionalHeader;

    SetFilePointer(h, sec_off, NULL, FILE_BEGIN);

    for (i = 0; i < nt.FileHeader.NumberOfSections; ++i) {
        if (!ReadFile(h, &sh, sizeof(sh), &got, NULL) || got != sizeof(sh))
            break;

        if (m->section_count >= MAX_MODULE_SECTIONS)
            break;

        if (sh.VirtualAddress != 0) {
            m->section_va[m->section_count] = m->base + sh.VirtualAddress;
            m->section_count++;
        }
    }

done:
    CloseHandle(h);

guess:
    /* No section read: .text at base + 0x1000, as GDB's own Windows code assumes. */
    if (m->section_count == 0)
        m->section_va[m->section_count++] = m->base + 0x1000;
}
