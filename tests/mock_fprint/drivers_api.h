#ifndef MOCK_DRIVERS_API_H
#define MOCK_DRIVERS_API_H

#include <assert.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef int gint;
typedef unsigned int guint;
typedef uint8_t guint8;
typedef uint16_t guint16;
typedef int gboolean;
typedef double gdouble;
typedef void *gpointer;
typedef const void *gconstpointer;
typedef char gchar;
typedef size_t gsize;

#define TRUE 1
#define FALSE 0
#define G_SOURCE_REMOVE FALSE
#define G_GNUC_UNUSED __attribute__((unused))

static inline void mock_autofree_cleanup(void *p) {
    void **pp = (void **)p;
    free(*pp);
}
#define g_autofree __attribute__((cleanup(mock_autofree_cleanup)))
#define g_malloc(sz) malloc(sz)

typedef struct {
    int code;
    char *message;
} GError;

static inline void g_error_free(GError *err) {
    if (err) {
        free(err->message);
        free(err);
    }
}

static inline void g_clear_error(GError **err) {
    if (err && *err) {
        g_error_free(*err);
        *err = NULL;
    }
}

typedef struct _FpImage {
    int width;
    int height;
    int ppmm;
    int flags;
    guint8 *data;
} FpImage;

#define FPI_IMAGE_PARTIAL 0
#define FPI_IMAGE_COLORS_INVERTED 0

static inline FpImage *fp_image_new(int w, int h) {
    FpImage *img = calloc(1, sizeof(FpImage));
    assert(img != NULL);
    img->width = w;
    img->height = h;
    img->data = calloc((size_t)w * (size_t)h, 1);
    assert(img->data != NULL);
    return img;
}

static inline void fp_image_free(FpImage *img) {
    if (img) {
        free(img->data);
        free(img);
    }
}

typedef enum {
    FPI_IMAGE_DEVICE_STATE_INACTIVE = 0,
    FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_ON = 1,
    FPI_IMAGE_DEVICE_STATE_CAPTURE = 2,
    FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_OFF = 3,
} FpiImageDeviceState;

typedef struct _FpImageDeviceClass FpImageDeviceClass;
typedef struct _FpDeviceClass FpDeviceClass;
typedef struct _GUsbDevice GUsbDevice;

typedef struct _FpDevice {
    int ref_count;
} FpDevice;

typedef struct _FpImageDevice {
    FpDevice parent;
} FpImageDevice;

typedef struct _FpiDeviceGoodix533c FpiDeviceGoodix533c;

struct _FpDeviceClass {
    const char *id;
    const char *full_name;
    int type;
    int scan_type;
    int nr_enroll_stages;
    const void *id_table;
};

struct _FpImageDeviceClass {
    int bz3_threshold;
    int img_width;
    int img_height;
    void (*img_open)(FpImageDevice *dev);
    void (*img_close)(FpImageDevice *dev);
    void (*activate)(FpImageDevice *dev);
    void (*change_state)(FpImageDevice *dev, FpiImageDeviceState state);
    void (*deactivate)(FpImageDevice *dev);
};

typedef struct {
    FpDeviceClass parent_class;
} FpDeviceClassWrap;

typedef struct {
    FpImageDeviceClass parent_class;
} FpiDeviceGoodix533cClass;

#define FP_DEVICE_TYPE_USB 1
#define FP_SCAN_TYPE_PRESS 1
#define FP_DEVICE_ERROR_GENERAL 1
#define FP_TYPE_IMAGE_DEVICE 0
#define FP_DEVICE_CLASS(k) ((FpDeviceClass *)(k))
#define FP_IMAGE_DEVICE_CLASS(k) ((FpImageDeviceClass *)(k))
#define FP_DEVICE(d) ((FpDevice *)(d))
#define FPI_DEVICE_GOODIX533C(d) ((FpiDeviceGoodix533c *)(d))

#define G_DECLARE_FINAL_TYPE(ModuleObjName, module_obj_name, MODULE, OBJ_NAME, ParentName) \
    typedef struct _##ModuleObjName ModuleObjName;

#define G_DEFINE_TYPE(TypeName, type_name, TYPE_PARENT)

typedef struct {
    uint16_t vid;
    uint16_t pid;
} FpIdEntry;

typedef struct {
    pthread_t tid;
} GThread;

typedef gpointer (*GThreadFunc)(gpointer data);
typedef gboolean (*GSourceFunc)(gpointer data);

static inline GThread *g_thread_try_new(const char *name, GThreadFunc func, gpointer data, GError **err) {
    (void)name;
    GThread *t = calloc(1, sizeof(GThread));
    if (!t) {
        if (err) {
            *err = calloc(1, sizeof(GError));
            (*err)->message = strdup("OOM");
        }
        return NULL;
    }
    if (pthread_create(&t->tid, NULL, func, data) != 0) {
        free(t);
        if (err) {
            *err = calloc(1, sizeof(GError));
            (*err)->message = strdup("pthread_create failed");
        }
        return NULL;
    }
    return t;
}

static inline gpointer g_thread_join(GThread *t) {
    gpointer ret = NULL;
    if (t) {
        pthread_join(t->tid, &ret);
        free(t);
    }
    return ret;
}

static inline void g_atomic_int_inc(volatile gint *atomic) {
    __atomic_add_fetch(atomic, 1, __ATOMIC_SEQ_CST);
}

static inline gint g_atomic_int_get(const volatile gint *atomic) {
    return __atomic_load_n(atomic, __ATOMIC_SEQ_CST);
}

static inline void g_atomic_int_set(volatile gint *atomic, gint newval) {
    __atomic_store_n(atomic, newval, __ATOMIC_SEQ_CST);
}

static inline gpointer g_object_ref(gpointer obj) {
    FpDevice *d = (FpDevice *)obj;
    __atomic_add_fetch(&d->ref_count, 1, __ATOMIC_SEQ_CST);
    return obj;
}

static inline void g_object_unref(gpointer obj) {
    FpDevice *d = (FpDevice *)obj;
    __atomic_sub_fetch(&d->ref_count, 1, __ATOMIC_SEQ_CST);
}

#define g_clear_object(pp) \
    do { \
        if (*(pp)) { \
            fp_image_free((FpImage *)(*(pp))); \
            *(pp) = NULL; \
        } \
    } while (0)

static inline void g_idle_add(GSourceFunc func, gpointer data) {
    /* Execute synchronously in mock harness? No, free data if unused or run on main thread. */
    func(data);
}

static inline void *g_new0_impl(size_t sz) {
    void *p = calloc(1, sz);
    assert(p != NULL);
    return p;
}
#define g_new0(type, n) ((type *)g_new0_impl(sizeof(type) * (size_t)(n)))
#define g_free(p) free(p)

static inline void explicit_bzero_compat(void *p, size_t n) {
    volatile unsigned char *vp = (volatile unsigned char *)p;
    while (n--) {
        *vp++ = 0;
    }
}
#ifndef explicit_bzero
#define explicit_bzero explicit_bzero_compat
#endif

static inline GUsbDevice *fpi_device_get_usb_device(FpDevice *dev) {
    (void)dev;
    return (GUsbDevice *)(uintptr_t)0x1;
}

static inline uint8_t g_usb_device_get_bus(GUsbDevice *u) {
    (void)u;
    return 255;
}

static inline uint8_t g_usb_device_get_address(GUsbDevice *u) {
    (void)u;
    return 255;
}

static inline GError *fpi_device_error_new_msg(int code, const char *fmt, ...) {
    (void)fmt;
    GError *e = calloc(1, sizeof(GError));
    assert(e != NULL);
    e->code = code;
    e->message = strdup("mock error");
    return e;
}

static int mock_open_calls = 0;
static int mock_close_calls = 0;
static int mock_activate_calls = 0;
static int mock_deactivate_calls = 0;
static int mock_session_errors = 0;

static inline void fpi_image_device_open_complete(FpImageDevice *dev, GError *err) {
    (void)dev;
    mock_open_calls++;
    if (err) g_error_free(err);
}

static inline void fpi_image_device_close_complete(FpImageDevice *dev, GError *err) {
    (void)dev;
    mock_close_calls++;
    if (err) g_error_free(err);
}

static inline void fpi_image_device_activate_complete(FpImageDevice *dev, GError *err) {
    (void)dev;
    mock_activate_calls++;
    if (err) g_error_free(err);
}

static inline void fpi_image_device_deactivate_complete(FpImageDevice *dev, GError *err) {
    (void)dev;
    mock_deactivate_calls++;
    if (err) g_error_free(err);
}

static inline void fpi_image_device_session_error(FpImageDevice *dev, GError *err) {
    (void)dev;
    mock_session_errors++;
    if (err) g_error_free(err);
}

static inline void fpi_image_device_image_captured(FpImageDevice *dev, FpImage *img) {
    (void)dev;
    fp_image_free(img);
}

static inline void fpi_image_device_report_finger_status(FpImageDevice *dev, gboolean present) {
    (void)dev;
    (void)present;
}

static inline void fp_warn(const char *fmt, ...) {
    (void)fmt;
}

#endif
