/*
 * Goodix 27c6:533c (GF5288 / 53xc) libfprint FpImageDevice driver
 * Delegates USB/TLS-PSK/FDT/capture to the Rust libgoodix_533c.so library.
 *
 * SPDX-License-Identifier: MIT
 */

#define FP_COMPONENT "goodix533c"

#include "drivers_api.h"
#include "goodix_533c.h"

#include <string.h>

struct _FpiDeviceGoodix533c
{
  FpImageDevice     parent;
  Goodix533cHandle *handle;
  GThread          *capture_thread;
  gint              stop_requested;
};

G_DECLARE_FINAL_TYPE (FpiDeviceGoodix533c, fpi_device_goodix533c, FPI,
                      DEVICE_GOODIX533C, FpImageDevice)
G_DEFINE_TYPE (FpiDeviceGoodix533c, fpi_device_goodix533c, FP_TYPE_IMAGE_DEVICE)

static const FpIdEntry id_table[] = {
  { .vid = 0x27c6, .pid = 0x533c },
  { .vid = 0x27c6, .pid = 0x538c },
  { .vid = 0x27c6, .pid = 0x530c },
  { .vid = 0x27c6, .pid = 0x5840 },
  { .vid = 0, .pid = 0 },
};

typedef struct
{
  FpImageDevice *dev;
  FpImage       *img;
  GError        *err;
} CaptureResult;

static void
join_capture_thread (FpiDeviceGoodix533c *self)
{
  if (self->capture_thread)
    {
      g_atomic_int_set (&self->stop_requested, 1);
      g_thread_join (self->capture_thread);
      self->capture_thread = NULL;
    }
}

static gboolean
deliver_capture_idle (gpointer user_data)
{
  CaptureResult *res = user_data;
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (res->dev);

  if (!g_atomic_int_get (&self->stop_requested))
    {
      if (res->err)
        {
          fpi_image_device_session_error (res->dev, res->err);
          res->err = NULL;
        }
      else if (res->img)
        {
          fpi_image_device_report_finger_status (res->dev, TRUE);
          fpi_image_device_image_captured (res->dev, res->img);
          res->img = NULL;
          fpi_image_device_report_finger_status (res->dev, FALSE);
        }
    }

  g_clear_object (&res->img);
  g_clear_error (&res->err);
  g_object_unref (res->dev);
  g_free (res);
  return G_SOURCE_REMOVE;
}

static gpointer
capture_thread_func (gpointer user_data)
{
  FpImageDevice *dev = user_data;
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (dev);
  const guint width = goodix_533c_width ();
  const guint height = goodix_533c_height ();
  const gsize frame_len = (gsize) width * (gsize) height;
  g_autofree guint8 *buf = g_malloc (frame_len);

  while (!g_atomic_int_get (&self->stop_requested))
    {
      int32_t rc = goodix_533c_capture (self->handle, 500, buf, frame_len);

      if (rc == GOODIX_533C_ERR_TIMEOUT)
        continue;

      CaptureResult *res = g_new0 (CaptureResult, 1);
      res->dev = g_object_ref (dev);

      if (rc == GOODIX_533C_OK)
        {
          FpImage *img = fp_image_new ((gint) width, (gint) height);
          memcpy (img->data, buf, frame_len);
          img->ppmm = 19.685; /* 500 DPI */
          img->flags = FPI_IMAGE_PARTIAL;
          res->img = img;
          g_idle_add (deliver_capture_idle, res);
          break;
        }
      else
        {
          res->err = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                               "goodix_533c_capture failed (%d): %s",
                                               rc,
                                               goodix_533c_last_error ());
          g_idle_add (deliver_capture_idle, res);
          break;
        }
    }

  g_object_unref (dev);
  return NULL;
}

static void
dev_open (FpImageDevice *dev)
{
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (dev);
  GUsbDevice *usb_dev = fpi_device_get_usb_device (FP_DEVICE (dev));
  guint8 bus = g_usb_device_get_bus (usb_dev);
  guint8 addr = g_usb_device_get_address (usb_dev);

  self->handle = goodix_533c_open_bus_addr (bus, addr);
  if (!self->handle)
    {
      GError *err = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                              "goodix_533c_open_bus_addr(%u,%u) failed: %s",
                                              bus,
                                              addr,
                                              goodix_533c_last_error ());
      fpi_image_device_open_complete (dev, err);
      return;
    }

  fpi_image_device_open_complete (dev, NULL);
}

static void
dev_close (FpImageDevice *dev)
{
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (dev);

  join_capture_thread (self);

  if (self->handle)
    {
      goodix_533c_close (self->handle);
      self->handle = NULL;
    }

  fpi_image_device_close_complete (dev, NULL);
}

static void
dev_activate (FpImageDevice *dev)
{
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (dev);

  join_capture_thread (self);
  g_atomic_int_set (&self->stop_requested, 0);
  fpi_image_device_activate_complete (dev, NULL);
}

static void
dev_change_state (FpImageDevice *dev, FpiImageDeviceState state)
{
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (dev);

  if (state == FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_ON)
    {
      join_capture_thread (self);
      g_atomic_int_set (&self->stop_requested, 0);
      self->capture_thread = g_thread_new ("goodix533c-cap",
                                           capture_thread_func,
                                           g_object_ref (dev));
    }
  else if (state == FPI_IMAGE_DEVICE_STATE_INACTIVE)
    {
      join_capture_thread (self);
    }
}

static void
dev_deactivate (FpImageDevice *dev)
{
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (dev);

  join_capture_thread (self);
  fpi_image_device_deactivate_complete (dev, NULL);
}

static void
fpi_device_goodix533c_init (FpiDeviceGoodix533c *self)
{
  self->handle = NULL;
  self->capture_thread = NULL;
  self->stop_requested = 0;
}

static void
fpi_device_goodix533c_class_init (FpiDeviceGoodix533cClass *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);
  FpImageDeviceClass *img_class = FP_IMAGE_DEVICE_CLASS (klass);

  dev_class->id = "goodix533c";
  dev_class->full_name = "Goodix 27c6:533c (Rust driver)";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->id_table = id_table;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->nr_enroll_stages = 5;

  img_class->img_open = dev_open;
  img_class->img_close = dev_close;
  img_class->activate = dev_activate;
  img_class->deactivate = dev_deactivate;
  img_class->change_state = dev_change_state;
  img_class->img_width = 108;
  img_class->img_height = 88;
  img_class->bz3_threshold = 15;
}
