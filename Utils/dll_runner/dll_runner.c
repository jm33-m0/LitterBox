/*
 * dll_runner.c - Minimal dialog-free Windows console DLL loader for LitterBox.
 *
 * Replaces rundll32.exe for local dynamic analysis so missing exports,
 * broken dependencies, or AV load blocks return a non-zero exit code on
 * stderr instead of popping a blocking RunDLL GUI dialog.
 *
 * Usage:
 *   dll_runner.exe <dll_path> <export_name_or_#ordinal> [extra_args...]
 *
 * Build (cross-compile from Linux):
 *   zig cc -target x86_64-windows-gnu -O2 -s -mconsole \
 *       Utils/dll_runner/dll_runner.c -o Utils/dll_runner/dll_runner.exe -lshell32
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef void (CALLBACK *RundllEntryFn)(HWND hwnd, HINSTANCE hinst, LPSTR lpszCmdLine, int nCmdShow);

static char *wide_to_ansi(const wchar_t *wstr) {
    int needed = WideCharToMultiByte(CP_ACP, 0, wstr, -1, NULL, 0, NULL, NULL);
    if (needed <= 0) {
        return NULL;
    }
    char *buf = (char *)malloc((size_t)needed);
    if (!buf) {
        return NULL;
    }
    if (WideCharToMultiByte(CP_ACP, 0, wstr, -1, buf, needed, NULL, NULL) <= 0) {
        free(buf);
        return NULL;
    }
    return buf;
}

static char *join_extra_args(int argc, wchar_t **argv, int start_idx) {
    if (start_idx >= argc) {
        char *empty = (char *)malloc(1);
        if (empty) {
            empty[0] = '\0';
        }
        return empty;
    }

    size_t total = 1;
    char **parts = (char **)calloc((size_t)(argc - start_idx), sizeof(char *));
    if (!parts) {
        return NULL;
    }

    for (int i = start_idx; i < argc; i++) {
        parts[i - start_idx] = wide_to_ansi(argv[i]);
        if (!parts[i - start_idx]) {
            for (int j = 0; j < i - start_idx; j++) {
                free(parts[j]);
            }
            free(parts);
            return NULL;
        }
        size_t part_len = strlen(parts[i - start_idx]);
        int needs_quotes = (part_len == 0 || strchr(parts[i - start_idx], ' ') != NULL ||
                            strchr(parts[i - start_idx], '\t') != NULL);
        total += part_len + (needs_quotes ? 3 : 1);
    }

    char *joined = (char *)malloc(total);
    if (!joined) {
        for (int i = 0; i < argc - start_idx; i++) {
            free(parts[i]);
        }
        free(parts);
        return NULL;
    }

    char *cursor = joined;
    for (int i = 0; i < argc - start_idx; i++) {
        if (i > 0) {
            *cursor++ = ' ';
        }
        size_t len = strlen(parts[i]);
        int needs_quotes = (len == 0 || strchr(parts[i], ' ') != NULL ||
                            strchr(parts[i], '\t') != NULL);
        if (needs_quotes) {
            *cursor++ = '"';
        }
        memcpy(cursor, parts[i], len);
        cursor += len;
        if (needs_quotes) {
            *cursor++ = '"';
        }
        free(parts[i]);
    }
    *cursor = '\0';
    free(parts);
    return joined;
}

int main(void) {
    /* Suppress all modal OS/loader error dialogs before touching the DLL. */
    DWORD err_mode = SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX;
    SetErrorMode(err_mode);
    SetThreadErrorMode(err_mode, NULL);

    int argc = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv || argc < 3) {
        fprintf(stderr, "Usage: dll_runner.exe <dll_path> <export_name_or_#ordinal> [args...]\n");
        if (argv) {
            LocalFree(argv);
        }
        return 2;
    }

    /* Resolve to an absolute path so LOAD_WITH_ALTERED_SEARCH_PATH is valid. */
    wchar_t full_path[32768];
    DWORD path_len = GetFullPathNameW(argv[1], (DWORD)(sizeof(full_path) / sizeof(full_path[0])), full_path, NULL);
    const wchar_t *load_target = (path_len > 0 && path_len < (sizeof(full_path) / sizeof(full_path[0]))) ? full_path : argv[1];

    HMODULE hmod = LoadLibraryExW(load_target, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!hmod) {
        DWORD err = GetLastError();
        char *dll_ansi = wide_to_ansi(load_target);
        fprintf(stderr, "LoadLibraryExW failed for %s (Win32 error %lu)\n",
                dll_ansi ? dll_ansi : "<unknown>", (unsigned long)err);
        free(dll_ansi);
        LocalFree(argv);
        return 1;
    }

    char *entry = wide_to_ansi(argv[2]);
    if (!entry || entry[0] == '\0') {
        fprintf(stderr, "Invalid DLL export name\n");
        free(entry);
        FreeLibrary(hmod);
        LocalFree(argv);
        return 1;
    }

    LPCSTR proc_name = entry;
    if (entry[0] == '#') {
        char *endptr = NULL;
        unsigned long ord = strtoul(entry + 1, &endptr, 10);
        if (!endptr || *endptr != '\0' || ord == 0 || ord > 0xFFFF) {
            fprintf(stderr, "Invalid DLL export ordinal: %s\n", entry);
            free(entry);
            FreeLibrary(hmod);
            LocalFree(argv);
            return 1;
        }
        proc_name = MAKEINTRESOURCEA((WORD)ord);
    }

    FARPROC proc = GetProcAddress(hmod, proc_name);
    if (!proc) {
        DWORD err = GetLastError();
        fprintf(stderr, "GetProcAddress failed for export '%s' (Win32 error %lu)\n",
                entry, (unsigned long)err);
        free(entry);
        FreeLibrary(hmod);
        LocalFree(argv);
        return 1;
    }

    char *cmdline = join_extra_args(argc, argv, 3);
    if (!cmdline) {
        fprintf(stderr, "Failed to allocate command line arguments\n");
        free(entry);
        FreeLibrary(hmod);
        LocalFree(argv);
        return 1;
    }

    RundllEntryFn entry_fn = (RundllEntryFn)(void *)proc;
    entry_fn(NULL, hmod, cmdline, SW_SHOWNORMAL);

    free(cmdline);
    free(entry);
    /* Skip FreeLibrary on the happy path so any background thread spawned by
     * the DLL is not unmapped out from under it before process exit. */
    LocalFree(argv);
    return 0;
}
