#include "context.h"
#include "windows.h"
#include "main.h"
#include "stdio.h"
#include "stdlib.h"
#include "string.h"

void handle_qxfer_features(const char* pkt, char* reply, int replysz);
void make_stop_reply(char* out, int outsz);
int parse_z0_packet(const char* pkt, DWORD* addr, DWORD* kind);
int parse_z_packet(const char* pkt, DWORD* addr, DWORD* kind);
int handle_vfile_packet(const char* pkt, char* reply, int replysz);
int parse_B_packet(const char* pkt, DWORD* addr, char* mode);
int handle_qFileLoadAddress(const char* pkt, char* reply, int replysz);
int handle_qxfer_libraries(const char* pkt, char* reply, int replysz);
int handle_qxfer_regions(const char* pkt, char* reply, int replysz);
int handle_qMemoryRegionInfo(const char* pkt, char* reply, int replysz);
int handle_qGetTIBAddr(const char* pkt, char* reply, int replysz);
int do_continue_common(char* reply, int replysz, DWORD status);
int parse_signal_packet(const char* pkt, DWORD* sig);
int parse_thread_id_token(const char* in, const char** end_out, DWORD* tid_out);
int parse_vcont_resume_action(const char* pkt, DWORD fallback_tid, char* action_out, DWORD* action_tid_out, DWORD* sig_out);

int parse_thread_id_token(const char* in, const char** end_out, DWORD* tid_out) {
    const char* p;
    char* end_hex;
    char* end_dec;
    DWORD tid_hex;
    DWORD tid_dec;

    p = in;

    if (*p == 'p') {
        p++;

        if (p[0] == '-' && p[1] == '1') {
            p += 2;
        } else {
            (void)strtoul(p, &end_hex, 16);
            if (end_hex == p)
                return 0;
            p = end_hex;
        }

        if (*p != '.')
            return 0;

        p++;
    }

    if (p[0] == '-' && p[1] == '1') {
        *tid_out = 0;
        *end_out = p + 2;
        return 1;
    }

    tid_hex = strtoul(p, &end_hex, 16);
    if (end_hex == p)
        return 0;

    if (tid_hex == 0) {
        *tid_out = 0;
        *end_out = end_hex;
        return 1;
    }

    tid_dec = strtoul(p, &end_dec, 10);

    if (find_thread(server_tid(tid_hex))) {
        *tid_out = server_tid(tid_hex);
        *end_out = end_hex;
        return 1;
    }

    if (end_dec == end_hex && tid_dec != 0 && find_thread(server_tid(tid_dec))) {
        *tid_out = server_tid(tid_dec);
        *end_out = end_hex;
        return 1;
    }

    if (g_ctx.dbg.thread_count == 1) {
        printf("Thread id '%.*s' did not match a known thread; using only thread %lu\n", (int)(end_hex - p), p,
               g_ctx.dbg.threads[0].tid);
        *tid_out = g_ctx.dbg.threads[0].tid;
        *end_out = end_hex;
        return 1;
    }

    return 0;
}

/*
   vCont;<action>[:<thread>]... with actions c, s, and C<sig> / S<sig>, which
   pass the pending exception to the program (any signal but 0).
*/
int parse_vcont_resume_action(const char* pkt, DWORD fallback_tid, char* action_out, DWORD* action_tid_out, DWORD* sig_out) {
    const char* p;
    char default_action = 0;
    char selected_action = 0;
    DWORD selected_tid = 0;
    char any_thread_action = 0;
    DWORD any_thread_tid = 0;
    DWORD default_sig = 0;
    DWORD selected_sig = 0;
    DWORD any_thread_sig = 0;

    if (strncmp(pkt, "vCont;", 6) != 0)
        return 0;

    p = pkt + 5;

    while (*p == ';') {
        char act;
        DWORD tid = 0;
        DWORD sig = 0;
        int has_tid = 0;
        const char* q;
        const char* end;

        p++;
        if (*p == '\0')
            return 0;

        act = *p++;
        if (act != 'c' && act != 's' && act != 'C' && act != 'S')
            return 0;

        if (act == 'C' || act == 'S') {
            char* sig_end;

            sig = strtoul(p, &sig_end, 16);
            if (sig_end == p)
                return 0;
            p = sig_end;
        }

        q = p;
        if (*q == ':') {
            q++;
            if (!parse_thread_id_token(q, &end, &tid))
                return 0;
            has_tid = 1;
            q = end;
        }

        if (*q != '\0' && *q != ';')
            return 0;

        if (has_tid) {
            if (any_thread_action == 0) {
                any_thread_action = act;
                any_thread_tid = tid;
                any_thread_sig = sig;
            }

            if (tid == fallback_tid) {
                selected_action = act;
                selected_tid = tid;
                selected_sig = sig;
            }
        } else {
            default_action = act;
            default_sig = sig;
        }

        p = q;
    }

    if (selected_action == 0) {
        selected_action = default_action;
        selected_sig = default_sig;
    }

    if (selected_action == 0 && any_thread_action != 0) {
        selected_action = any_thread_action;
        selected_tid = any_thread_tid;
        selected_sig = any_thread_sig;
    }

    if (selected_action == 0)
        return 0;

    *action_out = selected_action;
    *action_tid_out = selected_tid;
    *sig_out = selected_sig;
    return 1;
}

int handle_packet(const char* pkt_in, char* reply, int replysz) {
    char pktbuf[MAX_PACKET];
    char* pkt;
    DWORD saved_tid;
    DWORD suffix_tid = 0;
    int suffix_result;
    int had_packet_thread_override = 0;
    int keep_selected_tid = 0;
    int result = PACKET_NOT_HANDLED;

#define RETURN_HANDLE_PACKET(v)                                                                                                       \
    do {                                                                                                                              \
        result = (v);                                                                                                                 \
        goto done;                                                                                                                    \
    } while (0)

    reply[0] = '\0';

    strncpy(pktbuf, pkt_in, sizeof(pktbuf) - 1);
    pktbuf[sizeof(pktbuf) - 1] = '\0';
    pkt = pktbuf;

    saved_tid = g_ctx.dbg.current_tid;

    suffix_result = strip_thread_suffix(pkt, &suffix_tid);

    if (suffix_result < 0) {
        strcpy(reply, "E01");
        RETURN_HANDLE_PACKET(1);
    }

    if (suffix_result > 0 && suffix_tid != 0) {
        had_packet_thread_override = 1;
        g_ctx.dbg.current_tid = suffix_tid;
        printf("Temporarily switched to thread %lu for packet '%s'\n", suffix_tid, pkt);
    }

    // ---------------------------------------------------------------------------------
    if (strncmp(pkt, "qSupported", 10) == 0) {
        strcpy(reply, "PacketSize=3f00;"
                      "QStartNoAckMode+;"
                      "QThreadSuffixSupported+;"
                      "QListThreadsInStopReply+;"
                      "qXfer:features:read+;"
                      "qXfer:exec-file:read+;"
                      "qXfer:libraries:read+;"
                      "qXfer:gdbserver9x-regions:read+;" /* the memory map in one transfer */
                      "swbreak+;"
                      "QThreadEvents+;"
                      "hwbreak+;" /* Z1, Z2, Z4: DR0-DR3 */
                      "QGdbServer9x.Extensions+");
        RETURN_HANDLE_PACKET(PACKET_HANDLED);
    }
    // ---------------------------------------------------------------------------------
    if (strcmp(pkt, "QThreadSuffixSupported") == 0) {
        g_ctx.rsp.thread_suffix_supported = 1;
        strcpy(reply, "OK");
        RETURN_HANDLE_PACKET(1);
    }
    if (strncmp(pkt, "QGdbServer9x.Extensions:", 24) == 0) {
        if (strcmp(pkt + 24, "1") == 0 || strcmp(pkt + 24, "0") == 0) {
            g_ctx.rsp.extensions = pkt[24] == '1';
            strcpy(reply, "OK");
        } else {
            strcpy(reply, "E22");
        }
        RETURN_HANDLE_PACKET(1);
    }
    if (strncmp(pkt, "QThreadEvents:", 14) == 0) {
        g_ctx.rsp.thread_events = pkt[14] == '1';
        strcpy(reply, "OK");
        RETURN_HANDLE_PACKET(1);
    }
    if (strcmp(pkt, "QListThreadsInStopReply") == 0) {
        g_ctx.rsp.list_threads_in_stop_reply = 1;
        strcpy(reply, "OK");
        RETURN_HANDLE_PACKET(1);
    }
    if (strcmp(pkt, "qVAttachOrWaitSupported") == 0) {
        reply[0] = '\0';
        RETURN_HANDLE_PACKET(1);
    }
    if (strcmp(pkt, "QEnableErrorStrings") == 0) {
        reply[0] = '\0';
        RETURN_HANDLE_PACKET(1);
    }
    if (strcmp(pkt, "qOffsets") == 0) {
        reply[0] = '\0';
        RETURN_HANDLE_PACKET(1);
    }
    if (strcmp(pkt, "qStructuredDataPlugins") == 0) {
        strcpy(reply, "[]");
        RETURN_HANDLE_PACKET(1);
    }
    if (strcmp(pkt, "qShlibInfoAddr") == 0) {
        reply[0] = '\0';
        RETURN_HANDLE_PACKET(1);
    }
    if (strcmp(pkt, "qSymbol::") == 0) {
        strcpy(reply, "OK");
        RETURN_HANDLE_PACKET(1);
    }
    if (pkt[0] == 'x') {
        reply[0] = '\0';
        RETURN_HANDLE_PACKET(1);
    }
    if (strcmp(pkt, "!") == 0) {
        strcpy(reply, "OK");
        RETURN_HANDLE_PACKET(1);
    }
    if (strncmp(pkt, "QDisableRandomization", 21) == 0) {
        reply[0] = '\0';
        RETURN_HANDLE_PACKET(1);
    }
    if (strncmp(pkt, "vRun", 4) == 0) {
        make_stop_reply(reply, replysz);
        RETURN_HANDLE_PACKET(1);
    }
    // ---------------------------------------------------------------------------------
    if (strcmp(pkt, "qHostInfo") == 0) {
        char* p = reply;

        p += sprintf(p, "triple:");
        p = append_hex_string(p, "i686-pc-windows-msvc");

        p += sprintf(p, ";ptrsize:4;"
                        "watchpoint_exceptions_received:after;"
                        "endian:little;"
                        "os_version:4.10;"
                        "hostname:");

        p = append_hex_string(p, "WIN98");
        *p++ = ';';
        *p = '\0';

        RETURN_HANDLE_PACKET(1);
    }
    if (strcmp(pkt, "qProcessInfo") == 0) {
        char* p = reply;

        p += sprintf(p,
                     "pid:%lx;"
                     "parent-pid:0;"
                     "real-uid:ffffffff;"
                     "real-gid:ffffffff;"
                     "effective-uid:ffffffff;"
                     "effective-gid:ffffffff;"
                     "triple:",
                     g_ctx.dbg.process_id);

        p = append_hex_string(p, "i386-pc-windows");

        p += sprintf(p, ";ostype:windows;"
                        "endian:little;"
                        "ptrsize:4;");

        RETURN_HANDLE_PACKET(1);
    }
    // ---------------------------------------------------------------------------------
    if (strcmp(pkt, "vCont?") == 0) {
        strcpy(reply, "vCont;c;C;s;S");
        RETURN_HANDLE_PACKET(1);
    }
    // ---------------------------------------------------------------------------------
    if (strcmp(pkt, "?") == 0) {
        make_stop_reply(reply, replysz);
        RETURN_HANDLE_PACKET(PACKET_HANDLED);
    }
    if (pkt[0] == 'c') {
        set_pc_if_present(pkt);
        keep_selected_tid = 1;
        RETURN_HANDLE_PACKET(do_continue_common(reply, replysz, DBG_CONTINUE));
    }
    /*
       C<sig>[;addr] and S<sig>[;addr]: continue / step, passing the exception
       the program stopped on to its own handlers (any signal but 0).
    */
    if ((pkt[0] == 'C' || pkt[0] == 'S') && hexval((unsigned char)pkt[1]) >= 0) {
        DWORD sig;

        if (!parse_signal_packet(pkt, &sig)) {
            strcpy(reply, "E22");
            RETURN_HANDLE_PACKET(1);
        }

        keep_selected_tid = 1;
        if (pkt[0] == 'S') {
            RETURN_HANDLE_PACKET(step_once_for_frontend(reply, replysz, continue_status(sig != 0)));
        }
        RETURN_HANDLE_PACKET(do_continue_common(reply, replysz, continue_status(sig != 0)));
    }
    if (strncmp(pkt, "vCont;", 6) == 0) {
        char action = 0;
        DWORD action_tid = 0;
        DWORD sig = 0;
        DWORD status;

        if (!parse_vcont_resume_action(pkt, g_ctx.dbg.current_tid, &action, &action_tid, &sig)) {
            strcpy(reply, "E01");
            RETURN_HANDLE_PACKET(1);
        }

        if (action_tid != 0) {
            g_ctx.dbg.current_tid = action_tid;
            printf("Selected vCont thread %lu for packet '%s'\n", action_tid, pkt);
        }

        keep_selected_tid = 1;
        status = continue_status((action == 'C' || action == 'S') && sig != 0);
        if (action == 's' || action == 'S') {
            RETURN_HANDLE_PACKET(step_once_for_frontend(reply, replysz, status));
        }

        RETURN_HANDLE_PACKET(do_continue_common(reply, replysz, status));
    }
    if (pkt[0] == 's') {
        set_pc_if_present(pkt);
        RETURN_HANDLE_PACKET(step_once_for_frontend(reply, replysz, DBG_CONTINUE));
    }
    // ---------------------------------------------------------------------------------
    if (strncmp(pkt, "qXfer:features:read:", 20) == 0) {
        handle_qxfer_features(pkt, reply, replysz);
        RETURN_HANDLE_PACKET(PACKET_HANDLED);
    }
    // ---------------------------------------------------------------------------------
    if (strncmp(pkt, "qXfer:libraries:read:", 21) == 0) {
        RETURN_HANDLE_PACKET(handle_qxfer_libraries(pkt, reply, replysz));
    }
    if (strncmp(pkt, "qXfer:gdbserver9x-regions:read:", 31) == 0) {
        RETURN_HANDLE_PACKET(handle_qxfer_regions(pkt, reply, replysz));
    }
    // ---------------------------------------------------------------------------------
    if (pkt[0] == 'p') {
        read_one_register(pkt, reply, replysz);
        RETURN_HANDLE_PACKET(PACKET_HANDLED);
    }
    if (pkt[0] == 'P') {
        write_one_register(pkt, reply, replysz);
        RETURN_HANDLE_PACKET(PACKET_HANDLED);
    }
    if (strcmp(pkt, "g") == 0) {
        read_all_registers(reply, replysz);
        RETURN_HANDLE_PACKET(PACKET_HANDLED);
    }
    // ---------------------------------------------------------------------------------
    if (strncmp(pkt, "qFileLoadAddress:", 17) == 0) {
        RETURN_HANDLE_PACKET(handle_qFileLoadAddress(pkt, reply, replysz));
    }
    // ---------------------------------------------------------------------------------
    /*
       Z1 / z1: a hardware execute breakpoint; Z2 / z2: a write watchpoint;
       Z4 / z4: a read or write watchpoint. Length 1, 2 or 4, aligned to it.
       Z3 (read only) is not something x86 can do: the empty reply, the
       protocol's "not supported".
    */
    if ((pkt[0] == 'Z' || pkt[0] == 'z') && pkt[1] >= '1' && pkt[1] <= '4' && pkt[2] == ',') {
        DWORD addr, kind;
        int type, len, ok;

        if (!parse_z_packet(pkt, &addr, &kind)) {
            strcpy(reply, "E22");
            RETURN_HANDLE_PACKET(1);
        }
        if (pkt[1] == '3') {
            reply[0] = '\0';
            RETURN_HANDLE_PACKET(1);
        }

        type = pkt[1] == '1' ? 0 : pkt[1] == '2' ? 1 : 3;
        len = type == 0 ? 1 : (int)kind;
        if ((len != 1 && len != 2 && len != 4) || (addr % (DWORD)len) != 0) {
            strcpy(reply, "E22");
            RETURN_HANDLE_PACKET(1);
        }

        if (pkt[0] == 'Z')
            ok = insert_hw_breakpoint(type, addr, len);
        else
            ok = remove_hw_breakpoint(type, addr, len);

        strcpy(reply, ok ? "OK" : "E14"); /* E14: no free debug register, or the thread refused them */
        RETURN_HANDLE_PACKET(1);
    }
    if ((pkt[0] == 'Z' || pkt[0] == 'z') && pkt[1] == '0' && pkt[2] == ',') {
        DWORD addr, kind;
        int ok;

        if (!parse_z0_packet(pkt, &addr, &kind)) {
            strcpy(reply, "E22");
            RETURN_HANDLE_PACKET(1);
        }

        if (pkt[0] == 'Z')
            ok = insert_sw_breakpoint(addr, kind);
        else
            ok = remove_sw_breakpoint(addr);

        strcpy(reply, ok ? "OK" : "E14");
        RETURN_HANDLE_PACKET(1);
    }
    // ---------------------------------------------------------------------------------
    if (strcmp(pkt, "qfThreadInfo") == 0) {
        int i;
        char* p = reply;

        if (g_ctx.dbg.thread_count == 0) {
            strcpy(reply, "l");
            RETURN_HANDLE_PACKET(PACKET_HANDLED);
        }

        *p++ = 'm';
        for (i = 0; i < g_ctx.dbg.thread_count; ++i) {
            if (i)
                *p++ = ',';
            p += sprintf(p, "%lx", client_tid(g_ctx.dbg.threads[i].tid));
        }
        RETURN_HANDLE_PACKET(PACKET_HANDLED);
    }
    if (strcmp(pkt, "qsThreadInfo") == 0) {
        strcpy(reply, "l");
        RETURN_HANDLE_PACKET(PACKET_HANDLED);
    }
    if (strcmp(pkt, "jThreadsInfo") == 0) {
        int i;
        char* p = reply;

        p += sprintf(p, "[");

        for (i = 0; i < g_ctx.dbg.thread_count; ++i) {
            if (i)
                p += sprintf(p, ",");

            p += sprintf(p,
                         "{"
                         "\"tid\":%lu,"
                         "\"name\":\"Thread %lx\""
                         "}",
                         (unsigned long)client_tid(g_ctx.dbg.threads[i].tid),
                         (unsigned long)client_tid(g_ctx.dbg.threads[i].tid));
        }

        p += sprintf(p, "]");
        RETURN_HANDLE_PACKET(1);
    }
    if (pkt[0] == 'H') {
        DWORD tid;

        if (pkt[2] == '-' || pkt[2] == '0' || pkt[2] == '\0') {
            strcpy(reply, "OK");
            RETURN_HANDLE_PACKET(1);
        }

        tid = server_tid(strtoul(pkt + 2, NULL, 16));

        if (find_thread(tid)) {
            printf("Switching to thread %lu\n", tid);
            g_ctx.dbg.current_tid = tid;
            strcpy(reply, "OK");
        } else {
            strcpy(reply, "E01");
        }

        RETURN_HANDLE_PACKET(1);
    }
    if (strcmp(pkt, "qC") == 0) {
        DWORD tid = g_ctx.dbg.current_tid;

        if (tid == 0 && g_ctx.dbg.thread_count > 0)
            tid = g_ctx.dbg.threads[0].tid;

        sprintf(reply, "QC%lx", client_tid(tid));
        RETURN_HANDLE_PACKET(1);
    }
    // ---------------------------------------------------------------------------------
    if (strncmp(pkt, "qMemoryRegionInfo:", 18) == 0) {
        RETURN_HANDLE_PACKET(handle_qMemoryRegionInfo(pkt, reply, replysz));
    }
    // ---------------------------------------------------------------------------------
    if (strncmp(pkt, "qGetTIBAddr:", 12) == 0) {
        RETURN_HANDLE_PACKET(handle_qGetTIBAddr(pkt, reply, replysz));
    }
    // ---------------------------------------------------------------------------------
    if (pkt[0] == 'm') {
        read_memory_packet(pkt, reply, replysz);
        RETURN_HANDLE_PACKET(PACKET_HANDLED);
    }
    if (pkt[0] == 'M') {
        write_memory_packet(pkt, reply, replysz);
        RETURN_HANDLE_PACKET(PACKET_HANDLED);
    }
    // ---------------------------------------------------------------------------------
    // IDA's ctrl+f2
    if (pkt[0] == 'k') {
        cleanup_debuggee(1);
        RETURN_HANDLE_PACKET(PACKET_HANDLED);
    }
    // ---------------------------------------------------------------------------------
    if (strncmp(pkt, "vFile:", 6) == 0) {
        RETURN_HANDLE_PACKET(handle_vfile_packet(pkt, reply, replysz));
    }
    // ---------------------------------------------------------------------------------
    // This lets IDA read the module name
    if (strncmp(pkt, "qXfer:exec-file:read:", 21) == 0) {
        RETURN_HANDLE_PACKET(handle_qxfer_exec_file(pkt, reply, replysz));
    }
    // ---------------------------------------------------------------------------------
    // ---------------------------------------------------------------------------------
    // ---------------------------------------------------------------------------------

done:
    if (had_packet_thread_override && !keep_selected_tid) {
        g_ctx.dbg.current_tid = saved_tid;
    }

#undef RETURN_HANDLE_PACKET
    return result;
}

/*
   Format:
       C0b
       C0b;401041   (and continue at that address)
*/
int parse_signal_packet(const char* pkt, DWORD* sig) {
    char* end;

    *sig = strtoul(pkt + 1, &end, 16);

    if (*end == ';') {
        if (end[1] == '\0')
            return 0;
        set_pc(strtoul(end + 1, NULL, 16));
        return 1;
    }

    return *end == '\0';
}

int do_continue_common(char* reply, int replysz, DWORD status) {
    int r;

    if (g_ctx.dbg.process_exited) {
        make_stop_reply(reply, replysz);
        return 1;
    }

    if (g_ctx.dbg.suspended) {
        /*
           Stopped by an interrupt: no event to continue, and no breakpoint to
           step off (a thread on one has not run it yet, so it should stop
           there). The threads simply go again.
        */
        leave_suspended();
    } else {
        /* From an execute hit: off it first, or it hits again at once. */
        r = step_off_hw_breakpoint();

        if (r == 0) {
            strcpy(reply, "E01");
            return 1;
        }

        if (r == 2) {
            make_stop_reply(reply, replysz);
            return 1;
        }

        r = step_over_breakpoint_for_continue(status);

        if (r == 0) {
            strcpy(reply, "E01");
            return 1;
        }

        if (r == 2) {
            make_stop_reply(reply, replysz);
            return 1;
        }
    }

    if (!wait_for_interesting_stop_or_interrupt()) {
        strcpy(reply, "E02");
        return 1;
    }

    make_stop_reply(reply, replysz);
    return 1;
}

int handle_qGetTIBAddr(const char* pkt, char* reply, int replysz) {
    DWORD tid;
    DWORD tib = 0;

    if (strncmp(pkt, "qGetTIBAddr:", 12) != 0)
        return 0;

    tid = server_tid(strtoul(pkt + 12, NULL, 16));

    if (!get_tib_address(tid, &tib)) {
        strcpy(reply, "E01");
        return 1;
    }

    sprintf(reply, "%lx", tib);
    return 1;
}

int handle_qMemoryRegionInfo(const char* pkt, char* reply, int replysz) {
    DWORD addr;
    MEMORY_BASIC_INFORMATION mbi;
    SIZE_T got;
    char perms[4];
    char* p;
    const char* path;

    if (strncmp(pkt, "qMemoryRegionInfo:", 18) != 0)
        return 0;

    addr = strtoul(pkt + 18, NULL, 16);

    got = VirtualQueryEx(g_ctx.dbg.process_handle, (LPCVOID)addr, &mbi, sizeof(mbi));

    if (got == 0) {
        strcpy(reply, "E01");
        return 1;
    }

    protect_to_permissions(mbi.Protect, perms);

    p = reply;

    p += sprintf(p, "start:%lx;size:%lx;permissions:%s;", (DWORD)mbi.BaseAddress, (DWORD)mbi.RegionSize, perms);

    path = find_module_path_for_addr(addr);
    if (path && path[0]) {
        char posix_path[512];

        // make_posix_win_path(path, posix_path, sizeof(posix_path));
        make_lldb_module_path(path, posix_path, sizeof(posix_path));
        printf("PATH: %s\n", posix_path);

        p += sprintf(p, "name:");
        p = append_hex_string(p, posix_path);
        *p++ = ';';
        *p = '\0';
    }

    return 1;
}

int handle_qFileLoadAddress(const char* pkt, char* reply, int replysz) {
    char requested[512];
    int i;

    if (strncmp(pkt, "qFileLoadAddress:", 17) != 0)
        return 0;

    if (!decode_hex_string_all(pkt + 17, requested, sizeof(requested))) {
        strcpy(reply, "E22");
        return 1;
    }

    printf("[qFileLoadAddress]: '%s'\n", requested);

    refresh_modules();

    for (i = 0; i < g_ctx.mod.mod_count; ++i) {
        char posix_path[512];
        char lldb_path[512];

        /*
            posix_path:
                /D:/main/code/HelloWorld9x.exe

            lldb_path:
                D:/main/code/HelloWorld9x.exe
        */
        make_posix_win_path(g_ctx.mod.mods[i].path, posix_path, sizeof(posix_path));
        make_lldb_module_path(g_ctx.mod.mods[i].path, lldb_path, sizeof(lldb_path));

        if (same_module_path(requested, g_ctx.mod.mods[i].path) || same_module_path(requested, posix_path) ||
            same_module_path(requested, lldb_path)) {

            sprintf(reply, "00000000%08lx", g_ctx.mod.mods[i].base);
            return 1;
        }
    }

    strcpy(reply, "E01");
    return 1;
}

/* Z<n>,addr,kind for any n. */
int parse_z_packet(const char* pkt, DWORD* addr, DWORD* kind) {
    char* end;

    *addr = strtoul(pkt + 3, &end, 16);
    if (*end != ',')
        return 0;

    *kind = strtoul(end + 1, NULL, 16);
    return 1;
}

int parse_z0_packet(const char* pkt, DWORD* addr, DWORD* kind) {
    char* end;

    /*
       Format:
           Z0,401041,1
           z0,401041,1
    */

    if (!(pkt[0] == 'Z' || pkt[0] == 'z'))
        return 0;

    if (pkt[1] != '0' || pkt[2] != ',')
        return 0;

    *addr = strtoul(pkt + 3, &end, 16);
    if (*end != ',')
        return 0;

    *kind = strtoul(end + 1, NULL, 16);
    return 1;
}

void make_stop_reply(char* out, int outsz) {
    CONTEXT c;
    char* p = out;
    char* end = out + outsz;

    if (outsz <= 0)
        return;

    out[0] = '\0';

    if (g_ctx.dbg.process_exited) {
        sprintf(out, "W%02lx", g_ctx.dbg.exit_code & 0xff);
        return;
    }

    if (g_ctx.dbg.last_thread_event == 2) {
        /* QThreadEvents: a thread's exit */
        sprintf(out, "w%02lx;%lx", g_ctx.dbg.thread_exit_code & 0xff, client_tid(g_ctx.dbg.exited_tid));
        return;
    }

    p += sprintf(p, "T%02lxthread:%lx;", g_ctx.dbg.last_signal & 0xff, client_tid(g_ctx.dbg.current_tid));

    if (g_ctx.dbg.last_thread_event == 1)
        p += sprintf(p, "create:;"); /* QThreadEvents: a new thread */
    else if (g_ctx.dbg.last_library_event)
        p += sprintf(p, "library:;"); /* a DLL loaded or unloaded: the client reads the list again */

    if (g_ctx.dbg.last_hw_hit) {
        /* The protocol's own reasons for a debug register's hit. */
        struct hw_slot* s = &g_ctx.dbg.hw[g_ctx.dbg.last_hw_hit - 1];

        if (s->type == 0)
            p += sprintf(p, "hwbreak:;");
        else
            p += sprintf(p, "%s:%lx;", s->type == 1 ? "watch" : "awatch", s->addr);
    } else if (g_ctx.dbg.last_stop_was_breakpoint) {
        p += sprintf(p, "swbreak:;");
    } else if (g_ctx.dbg.last_stop_was_single_step) {
        // p += sprintf(p, "reason:trace;");
    }

    /*
       What Windows reported, which a signal number cannot say, in LLDB's
       convention (GDB ignores keys it does not know):
           reason:exception;description:<hex of the text>;
       with the text
           exception 0xc0000005 first-chance at 0x00401101
       ("second-chance" for the second). Not for our breakpoints (swbreak)
       nor for single steps, which LLDB expects as traces.
    */
    if (!g_ctx.dbg.suspended && !g_ctx.dbg.last_hw_hit && !g_ctx.dbg.last_stop_was_breakpoint &&
        !g_ctx.dbg.last_stop_was_single_step &&
        g_ctx.dbg.last_event.dwDebugEventCode == EXCEPTION_DEBUG_EVENT) {
        EXCEPTION_DEBUG_INFO* x = &g_ctx.dbg.last_event.u.Exception;
        char text[96];

        sprintf(text, "exception 0x%08lx %s-chance at 0x%08lx", x->ExceptionRecord.ExceptionCode,
                x->dwFirstChance ? "first" : "second", (DWORD)x->ExceptionRecord.ExceptionAddress);
        p += sprintf(p, "reason:exception;description:");
        p = append_hex_string(p, text);
        *p++ = ';';
        *p = '\0';
    }

    if (get_context_for_current(&c)) {
        p += sprintf(p, "08:");
        p = append_u32_le(p, c.Eip);
        *p++ = ';';
        *p = '\0';

        p += sprintf(p, "07:");
        p = append_u32_le(p, c.Esp);
        *p++ = ';';
        *p = '\0';
    }
}

// clang-format off
const char g_target_xml[] =
    "<target>"
      "<architecture>i386</architecture>"
      "<endian>little</endian>"
      "<feature name=\"org.gnu.gdb.i386.core\">"
        "<reg name=\"eax\" bitsize=\"32\" regnum=\"0\"/>"
        "<reg name=\"ebx\" bitsize=\"32\" regnum=\"1\"/>"
        "<reg name=\"ecx\" bitsize=\"32\" regnum=\"2\"/>"
        "<reg name=\"edx\" bitsize=\"32\" regnum=\"3\"/>"
        "<reg name=\"edi\" bitsize=\"32\" regnum=\"4\"/>"
        "<reg name=\"esi\" bitsize=\"32\" regnum=\"5\"/>"
        "<reg name=\"ebp\" bitsize=\"32\" regnum=\"6\"/>"
        "<reg name=\"esp\" bitsize=\"32\" regnum=\"7\"/>"
        "<reg name=\"eip\" bitsize=\"32\" regnum=\"8\"/>"
        "<reg name=\"eflags\" bitsize=\"32\" regnum=\"9\"/>"
        "<reg name=\"cs\" bitsize=\"32\" regnum=\"10\"/>"
        "<reg name=\"fs\" bitsize=\"32\" regnum=\"11\"/>"
        "<reg name=\"gs\" bitsize=\"32\" regnum=\"12\"/>"
        "<reg name=\"ss\" bitsize=\"32\" regnum=\"13\"/>"
        "<reg name=\"ds\" bitsize=\"32\" regnum=\"14\"/>"
        "<reg name=\"es\" bitsize=\"32\" regnum=\"15\"/>"
      "</feature>"
    "</target>";
// clang-format on

void handle_qxfer_features(const char* pkt, char* reply, int replysz) {
    const char* prefix = "qXfer:features:read:";
    const char* p;
    const char* annex;
    const char* offstr;
    const char* lenstr;
    char annex_buf[128];
    unsigned long offset;
    unsigned long length;
    unsigned long xml_len;
    unsigned long remain;
    unsigned long n;

    if (strncmp(pkt, prefix, strlen(prefix)) != 0) {
        reply[0] = 0;
        return;
    }

    p = pkt + strlen(prefix);

    /*
       Format now:
           target.xml:offset,length
    */

    annex = p;
    p = strchr(annex, ':');
    if (!p) {
        strcpy(reply, "E22");
        return;
    }

    if ((p - annex) >= sizeof(annex_buf)) {
        strcpy(reply, "E22");
        return;
    }

    memcpy(annex_buf, annex, p - annex);
    annex_buf[p - annex] = 0;

    offstr = p + 1;
    p = strchr(offstr, ',');
    if (!p) {
        strcpy(reply, "E22");
        return;
    }

    lenstr = p + 1;

    offset = strtoul(offstr, NULL, 16);
    length = strtoul(lenstr, NULL, 16);

    if (strcmp(annex_buf, "target.xml") != 0) {
        reply[0] = 0; /* unknown XML annex */
        printf(reply, "[warning]: qXfer:features:read: - EAnnex '%s' not found", annex_buf);
        return;
    }

    xml_len = (unsigned long)strlen(g_target_xml);

    if (offset >= xml_len) {
        strcpy(reply, "l");
        return;
    }

    remain = xml_len - offset;
    n = remain;

    if (n > length)
        n = length;

    if (n > (unsigned long)(replysz - 2))
        n = replysz - 2;

    // l = final chunk, m = ask again with larger offset
    reply[0] = ((offset + n) >= xml_len) ? 'l' : 'm';

    memcpy(reply + 1, g_target_xml + offset, n);
    reply[1 + n] = 0;
}

/*
   qXfer:gdbserver9x-regions:read::offset,length - the memory map (build_regions).
*/
int handle_qxfer_regions(const char* pkt, char* reply, int replysz) {
    const char* p;
    unsigned long offset;
    unsigned long length;
    unsigned long len;
    unsigned long n;

    p = strchr(pkt + 31, ':'); /* skip the (empty) annex */
    if (!p || !strchr(p, ',')) {
        strcpy(reply, "E22");
        return 1;
    }

    offset = strtoul(p + 1, NULL, 16);
    length = strtoul(strchr(p, ',') + 1, NULL, 16);

    /* Rebuild at the start of a transfer; serve chunks after. */
    if (offset == 0)
        build_regions();

    len = (unsigned long)g_ctx.mod.regions_len;

    if (offset >= len) {
        strcpy(reply, "l");
        return 1;
    }

    n = len - offset;

    if (n > length)
        n = length;

    if (n > (unsigned long)(replysz - 2))
        n = replysz - 2;

    reply[0] = ((offset + n) >= len) ? 'l' : 'm';
    memcpy(reply + 1, g_ctx.mod.regions + offset, n);
    reply[1 + n] = 0;
    return 1;
}

int handle_qxfer_libraries(const char* pkt, char* reply, int replysz) {
    const char* prefix = "qXfer:libraries:read:";
    const char* p;
    const char* offstr;
    unsigned long offset;
    unsigned long length;
    unsigned long xml_len;
    unsigned long n;

    if (strncmp(pkt, prefix, strlen(prefix)) != 0) {
        reply[0] = 0;
        return 1;
    }

    /*
       Format:
           qXfer:libraries:read:<annex>:offset,length
       The annex is empty for libraries, e.g. "qXfer:libraries:read::0,1eff".
    */
    p = pkt + strlen(prefix);

    p = strchr(p, ':'); /* skip the (empty) annex */
    if (!p) {
        strcpy(reply, "E22");
        return 1;
    }

    offstr = p + 1;
    p = strchr(offstr, ',');
    if (!p) {
        strcpy(reply, "E22");
        return 1;
    }

    offset = strtoul(offstr, NULL, 16);
    length = strtoul(p + 1, NULL, 16);

    /* Rebuild the snapshot at the start of a transfer; serve chunks after. */
    if (offset == 0)
        build_libraries_xml();

    xml_len = (unsigned long)g_ctx.mod.libraries_xml_len;

    if (offset >= xml_len) {
        strcpy(reply, "l");
        return 1;
    }

    n = xml_len - offset;

    if (n > length)
        n = length;

    if (n > (unsigned long)(replysz - 2))
        n = replysz - 2;

    /* l = final chunk, m = ask again with larger offset */
    reply[0] = ((offset + n) >= xml_len) ? 'l' : 'm';

    memcpy(reply + 1, g_ctx.mod.libraries_xml + offset, n);
    reply[1 + n] = 0;

    return 1;
}

int is_proc_maps_path(const char* path) {
    const char* p;

    if (strncmp(path, "/proc/", 6) != 0)
        return 0;

    p = strrchr(path, '/');
    if (!p)
        return 0;

    return strcmp(p, "/maps") == 0;
}

int handle_vfile_packet(const char* pkt, char* reply, int replysz) {

    if (strncmp(pkt, "vFile:setfs:", 12) == 0) {
        strcpy(reply, "F0");
        return 1;
    }

    if (strncmp(pkt, "vFile:open:", 11) == 0) {
        char filename[512];
        const char* after;
        HANDLE h;
        int slot;
        int i;

        if (!decode_hex_string_until_comma(pkt + 11, filename, sizeof(filename), &after)) {
            strcpy(reply, "F-1,16");
            return 1;
        }

        printf("[vFile]: open '%s'\n", filename);

        if (is_proc_maps_path(filename)) {
            build_proc_maps();
            g_ctx.mod.maps_fd_open = 1;
            sprintf(reply, "F%x", FAKE_MAPS_FD);
            return 1;
        }

        slot = -1;
        for (i = 0; i < MAX_VFILES; ++i) {
            if (!g_ctx.mod.vfiles[i].in_use) {
                slot = i;
                break;
            }
        }

        if (slot < 0) {
            strcpy(reply, "F-1,18");
            return 1;
        }

        h = CreateFile(filename, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING,
                       FILE_ATTRIBUTE_NORMAL, NULL);

        if (h == INVALID_HANDLE_VALUE) {
            printf("[vFile]: CreateFile('%s') failed: %lu\n", filename, GetLastError());
            strcpy(reply, "F-1,2");
            return 1;
        }

        g_ctx.mod.vfiles[slot].in_use = 1;
        g_ctx.mod.vfiles[slot].handle = h;

        sprintf(reply, "F%x", VFILE_FD_BASE + slot);
        return 1;
    }

    if (strncmp(pkt, "vFile:fstat:", 12) == 0) {
        unsigned long fd = strtoul(pkt + 12, NULL, 16);
        int slot = (int)fd - VFILE_FD_BASE;
        DWORD fsize;
        DWORD mtime;
        FILETIME written;
        unsigned char st[64];
        char* out;
        int i;

        if (slot < 0 || slot >= MAX_VFILES || !g_ctx.mod.vfiles[slot].in_use) {
            strcpy(reply, "F-1,9");
            return 1;
        }

        fsize = GetFileSize(g_ctx.mod.vfiles[slot].handle, NULL);
        if (fsize == (DWORD)0xFFFFFFFF && GetLastError() != NO_ERROR) {
            strcpy(reply, "F-1,5");
            return 1;
        }

        /* The modification time, as seconds since 1970. */
        mtime = 0;
        if (GetFileTime(g_ctx.mod.vfiles[slot].handle, NULL, NULL, &written)) {
            unsigned __int64 t = ((unsigned __int64)written.dwHighDateTime << 32) | written.dwLowDateTime;
            if (t > 116444736000000000)
                mtime = (DWORD)((t - 116444736000000000) / 10000000);
        }

        /* GDB's struct stat, big-endian: st_mode 8, st_nlink 12, st_size 28 (8 bytes), st_mtime 56. */
        memset(st, 0, sizeof(st));
        st[10] = 0x81;
        st[11] = 0xA4;
        st[15] = 1;
        st[32] = (unsigned char)(fsize >> 24);
        st[33] = (unsigned char)(fsize >> 16);
        st[34] = (unsigned char)(fsize >> 8);
        st[35] = (unsigned char)(fsize);
        for (i = 0; i < 3; ++i) { /* st_atime, st_mtime, st_ctime */
            st[52 + 4 * i] = (unsigned char)(mtime >> 24);
            st[53 + 4 * i] = (unsigned char)(mtime >> 16);
            st[54 + 4 * i] = (unsigned char)(mtime >> 8);
            st[55 + 4 * i] = (unsigned char)(mtime);
        }

        out = reply;
        out += sprintf(out, "F%x;", (unsigned)sizeof(st));
        out = append_escaped_binary(out, reply + replysz - 1, st, (int)sizeof(st));
        g_ctx.rsp.reply_len = (int)(out - reply);
        return 1;
    }

    if (strncmp(pkt, "vFile:pread:", 12) == 0) {
        unsigned long fd, count, offset;
        const char* p;
        int n;
        char* out;

        /*
            Format:
              vFile:pread:fd,count,offset
        */
        fd = strtoul(pkt + 12, (char**)&p, 16);
        if (*p != ',') {
            strcpy(reply, "F-1,16");
            return 1;
        }

        count = strtoul(p + 1, (char**)&p, 16);
        if (*p != ',') {
            strcpy(reply, "F-1,16");
            return 1;
        }

        offset = strtoul(p + 1, NULL, 16);

        printf("[vFile]: pread fd=%lu count=%lu offset=%lu\n", fd, count, offset);

        if (fd == FAKE_MAPS_FD) {
            if (!g_ctx.mod.maps_fd_open) {
                strcpy(reply, "F-1,9"); /* EBADF */
                return 1;
            }

            if (offset >= (unsigned long)g_ctx.mod.maps_len) {
                strcpy(reply, "F0;");
                return 1;
            }

            n = g_ctx.mod.maps_len - (int)offset;

            if ((unsigned long)n > count)
                n = (int)count;

            if (n > VFILE_PREAD_MAX)
                n = VFILE_PREAD_MAX;

            out = reply;
            out += sprintf(out, "F%x;", n);

            out = append_escaped_binary(out, reply + replysz - 1, (const unsigned char*)(g_ctx.mod.maps_buf + offset), n);
            g_ctx.rsp.reply_len = (int)(out - reply);

            return 1;
        }

        /* Real file on the host filesystem. */
        {
            int slot = (int)fd - VFILE_FD_BASE;
            HANDLE h;
            DWORD pos;
            DWORD got = 0;
            unsigned char buf[VFILE_PREAD_MAX];

            if (slot < 0 || slot >= MAX_VFILES || !g_ctx.mod.vfiles[slot].in_use) {
                strcpy(reply, "F-1,9"); /* EBADF */
                return 1;
            }

            h = g_ctx.mod.vfiles[slot].handle;

            pos = SetFilePointer(h, (LONG)offset, NULL, FILE_BEGIN);
            if (pos == (DWORD)0xFFFFFFFF && GetLastError() != NO_ERROR) {
                strcpy(reply, "F-1,5"); /* EIO */
                return 1;
            }

            /* Cap so the escaped payload always fits the reply buffer. */
            n = (int)count;
            if (n > (int)sizeof(buf))
                n = (int)sizeof(buf);

            if (!ReadFile(h, buf, (DWORD)n, &got, NULL)) {
                strcpy(reply, "F-1,5"); /* EIO */
                return 1;
            }

            out = reply;
            out += sprintf(out, "F%lx;", (unsigned long)got);
            out = append_escaped_binary(out, reply + replysz - 1, buf, (int)got);
            g_ctx.rsp.reply_len = (int)(out - reply); /* by length: the data may hold zero bytes */
            return 1;
        }
    }

    if (strncmp(pkt, "vFile:close:", 12) == 0) {
        unsigned long fd = strtoul(pkt + 12, NULL, 16);
        int slot;

        printf("[vFile]: close fd=%lu\n", fd);

        if (fd == FAKE_MAPS_FD) {
            g_ctx.mod.maps_fd_open = 0;
            strcpy(reply, "F0");
            return 1;
        }

        slot = (int)fd - VFILE_FD_BASE;
        if (slot >= 0 && slot < MAX_VFILES && g_ctx.mod.vfiles[slot].in_use) {
            CloseHandle(g_ctx.mod.vfiles[slot].handle);
            g_ctx.mod.vfiles[slot].in_use = 0;
            g_ctx.mod.vfiles[slot].handle = NULL;
            strcpy(reply, "F0");
            return 1;
        }

        strcpy(reply, "F-1,9");
        return 1;
    }

    reply[0] = 0;
    return 1;
}

int strip_thread_suffix(char* pkt, DWORD* tid_out) {
    char* s;
    char* id_start;
    const char* end;
    DWORD tid;

    /*
        Examples:
            p0;thread:567c;
            g;thread:567c;

        After this:
            p0;thread:567c; -> p0
            g;thread:567c;  -> g
    */

    s = strstr(pkt, ";thread:");
    if (!s)
        return 0; /* no suffix */

    id_start = s + 8; /* strlen(";thread:") */

    if (!parse_thread_id_token(id_start, &end, &tid))
        return -1;

    if (*end != ';')
        return -1;

    *s = '\0';

    if (tid_out)
        *tid_out = tid;

    return 1;
}
