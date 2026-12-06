// Exercise the Android dynamic linker using the SDK consumer's JNI entry point.
#include <dlfcn.h>
#include <jni.h>
#include <stdio.h>

int main(void)
{
	void *host = dlopen("librusttier_sdk_host.so", RTLD_NOW | RTLD_LOCAL);
	if (!host) {
		fprintf(stderr, "%s\n", dlerror());
		return 1;
	}
	jint (*load)(JavaVM *, void *) = (jint (*)(JavaVM *, void *))dlsym(host, "JNI_OnLoad");
	int valid = load && load(NULL, NULL) == JNI_VERSION_1_6 && dlsym(host, "Java_org_rusttier_sdk_Smoke_nodeId");
	dlclose(host);
	if (!valid)
		return 1;
	puts("Android SDK host JNI loaded successfully");
}
