LOCAL_PATH := $(call my-dir)
MAIN_LOCAL_PATH := $(call my-dir)

include $(CLEAR_VARS)
LOCAL_MODULE := tinjector
LOCAL_SRC_FILES := main.cpp
LOCAL_C_INCLUDES := $(MAIN_LOCAL_PATH)/core
LOCAL_CPPFLAGS := -Os -std=c++17 -Werror=format -fdata-sections -ffunction-sections -fvisibility=hidden -Wl,--exclude-libs,ALL
LOCAL_LDLIBS := -ldl -llog
include $(BUILD_EXECUTABLE)

include $(CLEAR_VARS)
LOCAL_MODULE := tinjector_hide
LOCAL_SRC_FILES := core/hide.cpp core/utils.cpp
LOCAL_C_INCLUDES := $(LOCAL_PATH)/core
LOCAL_CPPFLAGS := -Os -std=c++17 -fvisibility=hidden
LOCAL_LDLIBS := -llog
include $(BUILD_STATIC_LIBRARY)

include $(CLEAR_VARS)
LOCAL_MODULE := testso
LOCAL_SRC_FILES := testso.cpp
LOCAL_C_INCLUDES := $(LOCAL_PATH)/core
LOCAL_CPPFLAGS := -Os -std=c++17 -fvisibility=hidden
LOCAL_LDLIBS := -ldl -llog
LOCAL_STATIC_LIBRARIES := tinjector_hide
include $(BUILD_SHARED_LIBRARY)
