/* Smoke test the built DLL through the public Everything plugin entry point. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "../src/everything_plugin.h"
#include "../src/version.h"

typedef void *(EVERYTHING_PLUGIN_API *plugin_proc_t)(DWORD,void *);

static unsigned int allocations;

static unsigned char *EVERYTHING_PLUGIN_API duplicate_string(const unsigned char *text)
{
	unsigned char *copy = (unsigned char *)_strdup((const char *)text);
	if (!copy) exit(EXIT_FAILURE);
	allocations++;
	return copy;
}

static void EVERYTHING_PLUGIN_API free_memory(void *memory)
{
	if (memory)
	{
		if (!allocations) exit(EXIT_FAILURE);
		allocations--;
		free(memory);
	}
}

static void EVERYTHING_PLUGIN_API unexpected_host_call(void)
{
	fputs("Unexpected host callback during the DLL smoke test.\n",stderr);
	exit(EXIT_FAILURE);
}

static void *EVERYTHING_PLUGIN_API find_host_proc(const everything_plugin_utf8_t *name)
{
	if (!strcmp((const char *)name,"utf8_string_alloc_utf8_string")) return (void *)duplicate_string;
	if (!strcmp((const char *)name,"mem_free")) return (void *)free_memory;
	/* INIT resolves the full host table. KILL and these metadata queries only
	 * use the allocation callbacks above. An unexpected call fails the test. */
	return (void *)unexpected_host_call;
}

int wmain(int argc,wchar_t **argv)
{
	HMODULE dll;
	plugin_proc_t plugin;
	const char *version;
	int ok;

	if (argc != 2)
	{
		fputs("Pass the absolute path to the built plugin DLL.\n",stderr);
		return 1;
	}
	dll = LoadLibraryExW(argv[1],NULL,LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
	if (!dll)
	{
		fprintf(stderr,"Unable to load DLL (Windows error %lu).\n",GetLastError());
		return 1;
	}

	plugin = (plugin_proc_t)GetProcAddress(dll,"everything_plugin_proc");
	if (!plugin || !plugin(EVERYTHING_PLUGIN_PM_INIT,(void *)find_host_proc))
	{
		fputs("Plugin entry point missing or initialization failed.\n",stderr);
		FreeLibrary(dll);
		return 1;
	}
	version = (const char *)plugin(EVERYTHING_PLUGIN_PM_GET_VERSION,NULL);
	ok = version && !strcmp(version,PLUGINVERSION) &&
		(uintptr_t)plugin(EVERYTHING_PLUGIN_PM_GET_PLUGIN_VERSION,NULL) == EVERYTHING_PLUGIN_VERSION;
	if (!plugin(EVERYTHING_PLUGIN_PM_KILL,NULL) || allocations) ok = 0;
	if (!FreeLibrary(dll)) ok = 0;
	if (!ok)
	{
		fputs("Plugin metadata or teardown check failed.\n",stderr);
		return 1;
	}
	puts("Built DLL load, plugin initialization, metadata and teardown checks passed.");
	return 0;
}
