

void context_init();

int start_server(const char* host, unsigned short port);
void stop_server(void);
int recv_packet(char* out, int outsz);
int send_packet(const char* payload);
int send_packet_len(const char* payload, int len);
int handle_packet(const char* pkt, char* reply, int replysz);

int launch_debuggee(const char* cmdline);
void cleanup_debuggee(int terminate);
void read_memory_packet(const char* pkt, char* out, int outsz);
void write_memory_packet(const char* pkt, char* out, int outsz);
void read_all_registers(char* out, int outsz);
void read_one_register(const char* pkt, char* out, int outsz);
void write_one_register(const char* pkt, char* out, int outsz);
int continue_pending_event(DWORD status);
int step_over_breakpoint_for_continue(DWORD status);
DWORD continue_status(int pass);
int handle_possible_swbreak_hit(void);
int wait_for_interesting_stop();
int wait_for_interesting_stop_or_interrupt(void);
void leave_suspended(void);
int rsp_poll_interrupt(void);
int insert_sw_breakpoint(DWORD addr, DWORD kind);
int remove_sw_breakpoint(DWORD addr);
int insert_hw_breakpoint(int type, DWORD addr, int len);
int remove_hw_breakpoint(int type, DWORD addr, int len);
int step_off_hw_breakpoint(void);
void set_pc_if_present(const char* pkt);
void set_pc(DWORD addr);
int get_context_for_current(CONTEXT* ctx);
void make_stop_reply(char* out, int outsz);
int step_once_for_frontend(char* reply, int replysz, DWORD status);
void build_proc_maps(void);
int handle_qxfer_exec_file(const char* pkt, char* reply, int replysz);
HANDLE find_thread(DWORD tid);
int get_tib_address(DWORD tid, DWORD* out);
int refresh_modules_from_toolhelp(void);
int refresh_modules_from_peb(void);
int refresh_modules(void);
void make_posix_win_path(const char* win_path, char* out, int outsz);
void build_libraries_xml(void);
void build_regions(void);
const char* find_module_path_for_addr(DWORD addr);
int set_context_for_current(CONTEXT* ctx);
int strip_thread_suffix(char* pkt, DWORD* tid_out);
