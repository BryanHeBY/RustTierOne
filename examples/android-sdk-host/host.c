// Load the prebuilt C SDK from an independent Android JNI library.
#include "RustTierOne.h"
#include <jni.h>
#include <string.h>

JNIEXPORT jint JNICALL JNI_OnLoad(JavaVM *vm, void *reserved)
{
	(void)vm;
	(void)reserved;
	uint32_t abi = RT_abiVersion();
	return (abi >> 16) == (RT_ABI_VERSION >> 16) && abi >= RT_ABI_VERSION ? JNI_VERSION_1_6 : JNI_ERR;
}

JNIEXPORT jlong JNICALL Java_org_rusttier_sdk_Smoke_nodeId(JNIEnv *env, jclass cls, jstring path)
{
	(void)cls;
	if (!path)
		return 0;
	const char *input = (*env)->GetStringUTFChars(env, path, NULL);
	if (!input)
		return 0;
	RT_Runtime *runtime = NULL;
	RT_Bytes directory = {(const uint8_t *)input, strlen(input)};
	RT_ResultCode result = RT_Runtime_new(directory, &runtime);
	(*env)->ReleaseStringUTFChars(env, path, input);
	if (result != RT_OK)
		return 0;

	RT_StatusSnapshot *snapshot = NULL;
	jlong address = 0;
	if (RT_Runtime_status(runtime, &snapshot) == RT_OK) {
		address = (jlong)RT_StatusSnapshot_view(snapshot)->address;
		RT_StatusSnapshot_free(snapshot);
	}
	return RT_Runtime_free(runtime) == RT_OK ? address : 0;
}
