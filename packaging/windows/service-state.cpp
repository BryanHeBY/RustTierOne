// Capture the installed daemon's running state before a major upgrade removes it.

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <msiquery.h>
#include <winsvc.h>

extern "C" __declspec(dllexport) UINT __stdcall ReadServiceState(MSIHANDLE install)
{
	const auto manager = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
	if (!manager) {
		return ERROR_INSTALL_FAILURE;
	}
	const auto service = OpenServiceW(manager, L"RustTierOneService", SERVICE_QUERY_STATUS);
	const DWORD openError = service ? ERROR_SUCCESS : GetLastError();
	CloseServiceHandle(manager);
	if (!service) {
		if (openError != ERROR_SERVICE_DOES_NOT_EXIST) {
			return ERROR_INSTALL_FAILURE;
		}
		return MsiSetPropertyW(install, L"RUSTTIERWASRUNNING", L"0");
	}
	SERVICE_STATUS status{};
	const BOOL queried = QueryServiceStatus(service, &status);
	CloseServiceHandle(service);
	if (!queried || (status.dwCurrentState != SERVICE_RUNNING && status.dwCurrentState != SERVICE_STOPPED)) {
		return ERROR_INSTALL_FAILURE;
	}
	return MsiSetPropertyW(install, L"RUSTTIERWASRUNNING", status.dwCurrentState == SERVICE_RUNNING ? L"1" : L"0");
}
