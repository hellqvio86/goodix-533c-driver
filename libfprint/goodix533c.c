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
  GThread          *worker_thread;
  gint              stop_requested;
  gint              generation;
};

G_DECLARE_FINAL_TYPE (FpiDeviceGoodix533c, fpi_device_goodix533c, FPI,
                      DEVICE_GOODIX533C, FpImageDevice)
G_DEFINE_TYPE (FpiDeviceGoodix533c, fpi_device_goodix533c, FP_TYPE_IMAGE_DEVICE)

static const FpIdEntry id_table[] = {
  { .vid = 0x27c6, .pid = 0x533c },
  { .vid = 0, .pid = 0 },
};

typedef struct
{
  FpImageDevice *dev;
  gint           generation;
  FpImage       *img;
  gboolean       finger_off;
  GError        *err;
} WorkerResult;

static void
join_worker_thread (FpiDeviceGoodix533c *self)
{
  g_atomic_int_inc (&self->generation);
  if (self->worker_thread)
    {
      g_atomic_int_set (&self->stop_requested, 1);
      g_thread_join (self->worker_thread);
      self->worker_thread = NULL;
    }
}

static gboolean
deliver_worker_idle (gpointer user_data)
{
  WorkerResult *res = user_data;
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (res->dev);

  if (!g_atomic_int_get (&self->stop_requested) &&
      g_atomic_int_get (&self->generation) == res->generation)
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
        }
      else if (res->finger_off)
        {
          fpi_image_device_report_finger_status (res->dev, FALSE);
        }
    }

  g_clear_object (&res->img);
  g_clear_error (&res->err);
  g_object_unref (res->dev);
  g_free (res);
  return G_SOURCE_REMOVE;
}

#define GOODIX533C_SCALE 2
#define GOODIX533C_POLL_SLICE_MS 200

static FpImage *
upscale_bilinear_2x (const guint8 *src, guint src_w, guint src_h)
{
  const guint dst_w = src_w * GOODIX533C_SCALE;
  const guint dst_h = src_h * GOODIX533C_SCALE;
  FpImage *img = fp_image_new ((gint) dst_w, (gint) dst_h);

  for (guint y = 0; y < dst_h; y++)
    {
      gdouble sy = ((gdouble) y + 0.5) / GOODIX533C_SCALE - 0.5;
      if (sy < 0.0)
        sy = 0.0;
      guint y0 = (guint) sy;
      guint y1 = (y0 + 1 < src_h) ? (y0 + 1) : (src_h - 1);
      gdouble fy = sy - (gdouble) y0;

      for (guint x = 0; x < dst_w; x++)
        {
          gdouble sx = ((gdouble) x + 0.5) / GOODIX533C_SCALE - 0.5;
          if (sx < 0.0)
            sx = 0.0;
          guint x0 = (guint) sx;
          guint x1 = (x0 + 1 < src_w) ? (x0 + 1) : (src_w - 1);
          gdouble fx = sx - (gdouble) x0;

          gdouble p00 = src[y0 * src_w + x0];
          gdouble p10 = src[y0 * src_w + x1];
          gdouble p01 = src[y1 * src_w + x0];
          gdouble p11 = src[y1 * src_w + x1];

          gdouble top = p00 + fx * (p10 - p00);
          gdouble bot = p01 + fx * (p11 - p01);
          gdouble val = top + fy * (bot - top);
          if (val < 0.0)
            val = 0.0;
          if (val > 255.0)
            val = 255.0;
          img->data[y * dst_w + x] = (guint8) (val + 0.5);
        }
    }

  /* 2x upscale of ~250 dpi native sensor -> ~500 dpi (19.685 px/mm) for NBIS mindtct. */
  img->ppmm = 19.685;
  img->flags = FPI_IMAGE_PARTIAL;
  return img;
}

static gpointer
capture_thread_func (gpointer user_data)
{
  FpImageDevice *dev = user_data;
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (dev);
  const gint gen = g_atomic_int_get (&self->generation);
  const guint width = goodix_533c_width ();
  const guint height = goodix_533c_height ();
  const gsize frame_len = (gsize) width * (gsize) height;
  g_autofree guint8 *buf = g_malloc (frame_len);

  while (!g_atomic_int_get (&self->stop_requested))
    {
      int32_t rc = goodix_533c_capture (self->handle, GOODIX533C_POLL_SLICE_MS, buf, frame_len);

      if (rc == GOODIX_533C_ERR_TIMEOUT)
        continue;

      WorkerResult *res = g_new0 (WorkerResult, 1);
      res->dev = g_object_ref (dev);
      res->generation = gen;

      if (rc == GOODIX_533C_OK)
        {
          res->img = upscale_bilinear_2x (buf, width, height);
          explicit_bzero (buf, frame_len);
          g_idle_add (deliver_worker_idle, res);
          break;
        }
      else
        {
          explicit_bzero (buf, frame_len);
          res->err = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                               "goodix_533c_capture failed (%d): %s",
                                               rc,
                                               goodix_533c_last_error ());
          g_idle_add (deliver_worker_idle, res);
          break;
        }
    }

  explicit_bzero (buf, frame_len);
  g_object_unref (dev);
  return NULL;
}

static gpointer
finger_off_thread_func (gpointer user_data)
{
  FpImageDevice *dev = user_data;
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (dev);
  const gint gen = g_atomic_int_get (&self->generation);

  while (!g_atomic_int_get (&self->stop_requested))
    {
      int32_t rc = goodix_533c_wait_finger_up (self->handle, GOODIX533C_POLL_SLICE_MS);

      if (rc == GOODIX_533C_ERR_TIMEOUT)
        continue;

      WorkerResult *res = g_new0 (WorkerResult, 1);
      res->dev = g_object_ref (dev);
      res->generation = gen;

      if (rc == GOODIX_533C_OK)
        {
          res->finger_off = TRUE;
          g_idle_add (deliver_worker_idle, res);
          break;
        }
      else
        {
          res->err = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                               "goodix_533c_wait_finger_up failed (%d): %s",
                                               rc,
                                               goodix_533c_last_error ());
          g_idle_add (deliver_worker_idle, res);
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

  int32_t rc = goodix_533c_open_bus_addr_ex (bus, addr, &self->handle);
  if (rc != GOODIX_533C_OK || !self->handle)
    {
      GError *err = fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                                              "goodix_533c_open_bus_addr_ex(%u,%u) failed (%d): %s",
                                              bus,
                                              addr,
                                              rc,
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

  join_worker_thread (self);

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

  join_worker_thread (self);
  g_atomic_int_set (&self->stop_requested, 0);
  fpi_image_device_activate_complete (dev, NULL);
}

static void
dev_change_state (FpImageDevice *dev, FpiImageDeviceState state)
{
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (dev);

  if (state == FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_ON)
    {
      GError *err = NULL;
      join_worker_thread (self);
      g_atomic_int_set (&self->stop_requested, 0);
      self->worker_thread = g_thread_try_new ("goodix533c-cap",
                                              capture_thread_func,
                                              g_object_ref (dev),
                                              &err);
      if (!self->worker_thread)
        {
          g_object_unref (dev);
          fpi_image_device_session_error (dev, err);
        }
    }
  else if (state == FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_OFF)
    {
      GError *err = NULL;
      join_worker_thread (self);
      g_atomic_int_set (&self->stop_requested, 0);
      self->worker_thread = g_thread_try_new ("goodix533c-up",
                                              finger_off_thread_func,
                                              g_object_ref (dev),
                                              &err);
      if (!self->worker_thread)
        {
          g_object_unref (dev);
          fpi_image_device_session_error (dev, err);
        }
    }
  else if (state == FPI_IMAGE_DEVICE_STATE_INACTIVE)
    {
      join_worker_thread (self);
    }
}

static void
dev_deactivate (FpImageDevice *dev)
{
  FpiDeviceGoodix533c *self = FPI_DEVICE_GOODIX533C (dev);

  join_worker_thread (self);
  fpi_image_device_deactivate_complete (dev, NULL);
}

static void
fpi_device_goodix533c_init (FpiDeviceGoodix533c *self)
{
  self->handle = NULL;
  self->worker_thread = NULL;
  self->stop_requested = 0;
  self->generation = 0;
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
  img_class->img_width = 108 * GOODIX533C_SCALE;
  img_class->img_height = 88 * GOODIX533C_SCALE;
  img_class->bz3_threshold = 12;
}
