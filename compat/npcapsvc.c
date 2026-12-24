/*
 * The optional compatibility service, installed under the name "npcap".
 *
 * Wireshark's start page and Nmap look for a running service with that name
 * before they use the capture library. FOSSPcap's driver has a name of its own,
 * so this service exists only to be found: it reports that it is running, and
 * depends on the driver so that it runs only when capturing can work.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include <windows.h>

static WCHAR g_name[] = L"npcap";
static SERVICE_STATUS_HANDLE g_status;
static HANDLE g_stop;

static void
report(DWORD state, DWORD error)
{
    SERVICE_STATUS status;

    ZeroMemory(&status, sizeof(status));
    status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    status.dwCurrentState = state;
    status.dwControlsAccepted = (state == SERVICE_RUNNING) ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    status.dwWin32ExitCode = error;
    SetServiceStatus(g_status, &status);
}

static DWORD WINAPI
handler(DWORD control, DWORD type, LPVOID data, LPVOID context)
{
    UNREFERENCED_PARAMETER(type);
    UNREFERENCED_PARAMETER(data);
    UNREFERENCED_PARAMETER(context);

    switch (control) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        SetEvent(g_stop);
        return NO_ERROR;
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

static VOID WINAPI
service_main(DWORD argc, LPWSTR *argv)
{
    UNREFERENCED_PARAMETER(argc);
    UNREFERENCED_PARAMETER(argv);

    /* Created first: the handler may be called as soon as it is registered. */
    g_stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_status = RegisterServiceCtrlHandlerExW(g_name, handler, NULL);
    if (g_status == NULL)
        return;
    if (g_stop == NULL) {
        report(SERVICE_STOPPED, GetLastError());
        return;
    }
    report(SERVICE_RUNNING, NO_ERROR);
    WaitForSingleObject(g_stop, INFINITE);
    report(SERVICE_STOPPED, NO_ERROR);
}

int
main(void)
{
    static const SERVICE_TABLE_ENTRYW table[] = { { g_name, service_main }, { NULL, NULL } };

    /* Fails when started by hand instead of by the service manager. */
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}
