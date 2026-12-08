/* Native Win32 controls with the plugin's normal Options message entry points.
 * The host callbacks below cover the ASCII fixtures used by this test. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0501
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static unsigned int warnings;
static WCHAR replay_path[160];
#define HTTP_SERVER_TOTP_REPLAY_REGISTRY_PATH replay_path

static void fixed_time(FILETIME *now)
{
	ULARGE_INTEGER ticks;
	ticks.QuadPart = 116444736000000000ULL + 59 * 10000000ULL;
	now->dwLowDateTime = ticks.LowPart;
	now->dwHighDateTime = ticks.HighPart;
}
struct sorted_list_s;

static int open_answer = IDNO;
static unsigned int confirmations;

static int WINAPI capture_warning(HWND parent,LPCWSTR message,LPCWSTR title,UINT type)
{
	(void)parent; (void)message; (void)title; (void)type;
	if ((type & MB_TYPEMASK) == MB_YESNO)
	{
		if ((type & MB_DEFMASK) != MB_DEFBUTTON2) abort();
		confirmations++;
		if (open_answer == IDYES) return IDYES;
		warnings++;
		return IDNO;
	}
	warnings++;
	return IDOK;
}

#define GetSystemTimeAsFileTime fixed_time
#define MessageBoxW capture_warning
#include "../src/http_server.c"
#undef MessageBoxW
#undef GetSystemTimeAsFileTime

#define CHECK(expr) do { if (!(expr)) { fprintf(stderr,"Line %d: %s\n",__LINE__,#expr); exit(1); } } while (0)
typedef everything_plugin_utf8_t utf8;
typedef everything_plugin_utf8_buf_t buffer_t;

static void debug_message(const utf8 *format,...) { (void)format; }

static utf8 *WINAPI copy_text(const utf8 *s)
{
	utf8 *copy = (utf8 *)_strdup((const char *)s);
	CHECK(copy);
	return copy;
}

static utf8 *WINAPI replace_text(utf8 *old,const utf8 *s)
{
	utf8 *copy = copy_text(s);
	free(old);
	return copy;
}

static int WINAPI compare_text(const utf8 *a,const utf8 *b)
{
	return strcmp((const char *)a,(const char *)b);
}

static void WINAPI init_buffer(buffer_t *buf)
{
	buf->buf = buf->stack;
	buf->size = sizeof(buf->stack);
	buf->len = 0;
	buf->buf[0] = 0;
}

static void WINAPI kill_buffer(buffer_t *buf) { (void)buf; }

static void WINAPI read_edit(HWND page,int id,buffer_t *buf)
{
	CHECK(GetDlgItem(page,id));
	CHECK(GetWindowTextLengthA(GetDlgItem(page,id)) < (int)buf->size);
	buf->len = GetDlgItemTextA(page,id,(char *)buf->buf,(int)buf->size);
}

static int WINAPI write_edit(HWND page,int id,const utf8 *s)
{
	return SetDlgItemTextA(page,id,(const char *)s);
}

static void WINAPI enable_control(HWND page,int id,int enabled)
{
	EnableWindow(GetDlgItem(page,id),enabled);
}

static HWND control(HWND page,int id,const char *class_name,const utf8 *text,DWORD style)
{
	HWND hwnd = CreateWindowExA(0,class_name,(const char *)text,WS_CHILD|WS_VISIBLE|style,
		0,0,160,24,page,(HMENU)(INT_PTR)id,GetModuleHandleW(NULL),NULL);
	CHECK(hwnd);
	return hwnd;
}

static HWND WINAPI make_check(HWND page,int id,DWORD style,int checked,const utf8 *s)
{
	HWND hwnd = control(page,id,"BUTTON",s,style|BS_AUTOCHECKBOX);
	CheckDlgButton(page,id,checked ? BST_CHECKED : BST_UNCHECKED);
	return hwnd;
}

static HWND WINAPI make_label(HWND page,int id,DWORD style,const utf8 *s) { return control(page,id,"STATIC",s,style); }
static HWND WINAPI make_edit(HWND page,int id,DWORD style,const utf8 *s) { return control(page,id,"EDIT",s,style); }
static HWND WINAPI make_button(HWND page,int id,DWORD style,const utf8 *s) { return control(page,id,"BUTTON",s,style); }
static HWND WINAPI make_password(HWND page,int id,DWORD style,const utf8 *s) { return make_edit(page,id,style|ES_PASSWORD,s); }

static HWND WINAPI make_number(HWND page,int id,DWORD style,__int64 value)
{
	HWND hwnd = make_edit(page,id,style,(const utf8 *)"");
	SetDlgItemInt(page,id,(UINT)value,FALSE);
	return hwnd;
}

static void WINAPI tooltip(HWND tool,HWND page,int id,const utf8 *s) { (void)tool; (void)page; (void)id; (void)s; }
static const utf8 *WINAPI label(int id) { (void)id; return (const utf8 *)"Option"; }

/* Simulate a second host start with no saved whitelist or enabled server. */
static int WINAPI get_number(struct sorted_list_s *data,const utf8 *name,int previous)
{
	(void)data;
	return !strcmp((const char *)name,"enabled") ? 0 : previous;
}

static utf8 *WINAPI get_string(struct sorted_list_s *data,const utf8 *name,utf8 *previous)
{
	if (data && !strcmp((const char *)name,"totp_secret")) return replace_text(previous,(const utf8 *)data);
	return previous;
}

static void install_host_callbacks(void)
{
	everything_plugin_debug_printf = debug_message;
	everything_plugin_get_setting_int = get_number;
	everything_plugin_get_setting_string = get_string;
	everything_plugin_os_create_checkbox = make_check;
	everything_plugin_os_create_static = make_label;
	everything_plugin_os_create_edit = make_edit;
	everything_plugin_os_create_password_edit = make_password;
	everything_plugin_os_create_number_edit = make_number;
	everything_plugin_os_create_button = make_button;
	everything_plugin_os_enable_or_disable_dlg_item = enable_control;
	everything_plugin_os_get_dlg_text = read_edit;
	everything_plugin_os_set_dlg_text = write_edit;
	everything_plugin_os_add_tooltip = tooltip;
	everything_plugin_localization_get_string = label;
	everything_plugin_utf8_buf_init = init_buffer;
	everything_plugin_utf8_buf_kill = kill_buffer;
	everything_plugin_utf8_string_alloc_utf8_string = copy_text;
	everything_plugin_utf8_string_realloc_utf8_string = replace_text;
	everything_plugin_utf8_string_compare = compare_text;
	everything_plugin_mem_alloc = malloc;
	everything_plugin_mem_free = free;
}

static HWND open_page(void)
{
	everything_plugin_load_options_page_t load = {0};
	load.page_hwnd = CreateWindowExW(0,L"STATIC",L"HTTP options test",0,0,0,500,640,HWND_MESSAGE,NULL,GetModuleHandleW(NULL),NULL);
	CHECK(load.page_hwnd);
	CHECK(everything_plugin_proc(EVERYTHING_PLUGIN_PM_LOAD_OPTIONS_PAGE,&load));
	return load.page_hwnd;
}

static void page_message(HWND page,UINT message,WPARAM command)
{
	everything_plugin_options_page_proc_t event = {0};
	event.page_hwnd = page;
	event.options_hwnd = page;
	event.msg = message;
	event.wParam = command;
	CHECK(everything_plugin_proc(EVERYTHING_PLUGIN_PM_OPTIONS_PAGE_PROC,&event));
}

static void close_page(HWND page)
{
	page_message(page,WM_DESTROY,0);
	CHECK(DestroyWindow(page));
}

static void apply(HWND page,int expected_success)
{
	everything_plugin_save_options_page_t save = {0};
	unsigned int before = warnings;
	save.page_hwnd = page;
	CHECK(everything_plugin_proc(EVERYTHING_PLUGIN_PM_SAVE_OPTIONS_PAGE,&save));
	CHECK((save.enable_apply == 0) == expected_success);
	CHECK(warnings == before + (expected_success ? 0 : 1));
}

static void check_notice(HWND page,const wchar_t *fragment)
{
	HWND notice = GetDlgItem(page,HTTP_SERVER_PLUGIN_ID_AUTH_NOTICE);
	wchar_t text[256];
	CHECK(notice);
	if (fragment)
	{
		CHECK(GetWindowLongW(notice,GWL_STYLE) & WS_VISIBLE);
		CHECK(GetWindowTextW(notice,text,256) > 0);
		CHECK(wcsstr(text,fragment));
	}
	else CHECK(!(GetWindowLongW(notice,GWL_STYLE) & WS_VISIBLE));
}

int main(void)
{
	http_server_t active_server = {0};
	char oversized_legacy[HTTP_SERVER_MAX_SEED_TEXT + 2];
	HWND page;
	install_host_callbacks();
	swprintf(replay_path,sizeof(replay_path)/sizeof(*replay_path),L"Software\\EverythingHttpTests\\Options-%lu-%lu",
		(unsigned long)GetCurrentProcessId(),(unsigned long)GetTickCount());
	http_server_username = copy_text((const utf8 *)"alice");
	http_server_password = copy_text((const utf8 *)"saved");
	http_server_bindings = copy_text((const utf8 *)"");
	http_server_home = copy_text((const utf8 *)"");
	http_server_default_page = copy_text((const utf8 *)"");
	http_server_log_file_name = copy_text((const utf8 *)"");
	http_server_ip_whitelist = copy_text((const utf8 *)"192.0.2.8");
	http_server_totp_secret = copy_text((const utf8 *)"");
	http_server_stored_seed = copy_text((const utf8 *)"dpapi1:00");
	http_server_enabled = http_server_totp_enabled = http_server_allow_file_download = 1;
	active_server.port = http_server_port;
	active_server.bindings = (utf8 *)"";
	_http_server = &active_server;
	http_server_auth_init();
	page = open_page();

	/* Losing DPAPI access must still permit revoking an exemption and downloads. */
	check_notice(page,L"cannot unlock");
	CHECK(!IsWindowEnabled(GetDlgItem(page,HTTP_SERVER_PLUGIN_ID_PASSWORD_EDITBOX)));
	CHECK(SetDlgItemTextA(page,HTTP_SERVER_PLUGIN_ID_ALLOWLIST_EDITBOX,""));
	CHECK(CheckDlgButton(page,HTTP_SERVER_PLUGIN_ID_ALLOW_FILE_DOWNLOAD_TICKBOX,BST_UNCHECKED));
	apply(page,1);
	CHECK(http_server_totp_enabled && !*http_server_ip_whitelist && !http_server_allow_file_download);
	CHECK(!strcmp((const char *)http_server_stored_seed,"dpapi1:00"));

	CHECK(CheckDlgButton(page,HTTP_SERVER_PLUGIN_ID_TOTP_TICKBOX,BST_UNCHECKED));
	page_message(page,WM_COMMAND,MAKEWPARAM(HTTP_SERVER_PLUGIN_ID_TOTP_TICKBOX,BN_CLICKED));
	CHECK(IsWindowEnabled(GetDlgItem(page,HTTP_SERVER_PLUGIN_ID_PASSWORD_EDITBOX)));
	CHECK(SetDlgItemTextA(page,HTTP_SERVER_PLUGIN_ID_PASSWORD_EDITBOX,""));
	apply(page,0);
	CHECK(http_server_totp_enabled && !strcmp((const char *)http_server_password,"saved"));

	CHECK(confirmations == 1);
	open_answer = IDYES;
	CHECK(SetDlgItemTextA(page,HTTP_SERVER_PLUGIN_ID_ALLOWLIST_EDITBOX,"127.0.0.1"));
	apply(page,1);
	CHECK(confirmations == 2 && !http_server_totp_enabled && !*http_server_username && !*http_server_password);
	CHECK(!strcmp((const char *)http_server_ip_whitelist,"127.0.0.1"));
	CHECK(GetWindowTextLengthW(GetDlgItem(page,HTTP_SERVER_PLUGIN_ID_USERNAME_EDITBOX)) == 0);
	CHECK(SetDlgItemTextA(page,HTTP_SERVER_PLUGIN_ID_PASSWORD_EDITBOX,"saved"));
	CHECK(SetDlgItemTextA(page,HTTP_SERVER_PLUGIN_ID_USERNAME_EDITBOX,"bad:name"));
	apply(page,0);
	CHECK(!*http_server_username);
	CHECK(SetDlgItemTextA(page,HTTP_SERVER_PLUGIN_ID_USERNAME_EDITBOX,"alice"));
	apply(page,1);
	CHECK(!http_server_totp_enabled && !strcmp((const char *)http_server_password,"saved"));

	/* Format-valid seed, absent enrollment proof. */
	CHECK(SetDlgItemTextA(page,HTTP_SERVER_PLUGIN_ID_TOTP_SECRET_EDITBOX,"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
	CHECK(CheckDlgButton(page,HTTP_SERVER_PLUGIN_ID_TOTP_TICKBOX,BST_CHECKED));
	page_message(page,WM_COMMAND,MAKEWPARAM(HTTP_SERVER_PLUGIN_ID_TOTP_TICKBOX,BN_CLICKED));
	CHECK(IsDlgButtonChecked(page,HTTP_SERVER_PLUGIN_ID_TOTP_TICKBOX) == BST_CHECKED);
	apply(page,0);
	CHECK(!http_server_totp_enabled && !*http_server_totp_secret);

	/* Cancel discards reset intent with the page; Apply forgets the envelope. */
	page_message(page,WM_COMMAND,MAKEWPARAM(HTTP_SERVER_PLUGIN_ID_RESTORE_DEFAULTS,BN_CLICKED));
	close_page(page);
	CHECK(!strcmp((const char *)http_server_stored_seed,"dpapi1:00"));
	page = open_page();
	CHECK(!GetPropW(page,HTTP_SERVER_RESET_SEED_PROPERTY));
	page_message(page,WM_COMMAND,MAKEWPARAM(HTTP_SERVER_PLUGIN_ID_RESTORE_DEFAULTS,BN_CLICKED));
	_http_server = NULL;
	apply(page,1);
	CHECK(!http_server_enabled && !*http_server_stored_seed);
	check_notice(page,NULL);

	/* A pending edit can fail validation, but an explicit stop always takes effect. */
	http_server_enabled = 1;
	CHECK(SetDlgItemTextA(page,HTTP_SERVER_PLUGIN_ID_ALLOWLIST_EDITBOX,"invalid"));
	apply(page,0);
	CHECK(!http_server_enabled);
	close_page(page);

	/* A migration failure remains visible after ordinary page navigation. */
	memset(oversized_legacy,'A',sizeof(oversized_legacy)-1);
	oversized_legacy[sizeof(oversized_legacy)-1] = 0;
	CHECK(everything_plugin_proc(EVERYTHING_PLUGIN_PM_START,oversized_legacy));
	page = open_page();
	check_notice(page,L"could not protect");
	close_page(page);
	page = open_page();
	check_notice(page,L"could not protect");
	close_page(page);

	/* A legacy marker explains the required recovery across subsequent host starts. */
	http_server_ip_whitelist = replace_text(http_server_ip_whitelist,(const utf8 *)"192.0.2.2");
	CHECK(everything_plugin_proc(EVERYTHING_PLUGIN_PM_START,(void *)HTTP_SERVER_PENDING_PREFIX "fixture"));
	CHECK(!*http_server_ip_whitelist);
	page = open_page();
	check_notice(page,L"could not be migrated");
	close_page(page);

	/* The verifier uses the real CNG HMAC, DPAPI and replay store with an RFC 6238 test vector. */
	http_server_username = replace_text(http_server_username,(const utf8 *)"alice");
	http_server_password = replace_text(http_server_password,(const utf8 *)"original");
	http_server_enabled = 1;
	active_server.port = http_server_port;
	page = open_page();
	_http_server = &active_server;
	CHECK(SetDlgItemTextA(page,HTTP_SERVER_PLUGIN_ID_PASSWORD_EDITBOX,"draft-only"));
	CHECK(SetDlgItemTextA(page,HTTP_SERVER_PLUGIN_ID_TOTP_SECRET_EDITBOX,"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"));
	CHECK(CheckDlgButton(page,HTTP_SERVER_PLUGIN_ID_TOTP_TICKBOX,BST_CHECKED));
	page_message(page,WM_COMMAND,MAKEWPARAM(HTTP_SERVER_PLUGIN_ID_TOTP_TICKBOX,BN_CLICKED));
	CHECK(!IsWindowEnabled(GetDlgItem(page,HTTP_SERVER_PLUGIN_ID_PASSWORD_EDITBOX)));
	CHECK(SetDlgItemTextA(page,HTTP_SERVER_PLUGIN_ID_TOTP_CODE_EDITBOX,"287082"));
	apply(page,1);
	CHECK(http_server_totp_enabled && !strcmp((const char *)http_server_password,"original"));
	CHECK(!strncmp((const char *)http_server_stored_seed,HTTP_SERVER_DPAPI_PREFIX,sizeof(HTTP_SERVER_DPAPI_PREFIX)-1));
	check_notice(page,NULL);
	close_page(page);
	CHECK(RegDeleteKeyW(HKEY_CURRENT_USER,replay_path) == ERROR_SUCCESS);
	http_server_auth_kill();
	puts("HTTP Server options checks passed");
	return 0;
}
