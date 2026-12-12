#include "../../libfprint/goodix533c.c"

int main(void) {
    FpiDeviceGoodix533cClass klass;
    memset(&klass, 0, sizeof(klass));
    fpi_device_goodix533c_class_init(&klass);

    FpImageDeviceClass *img_cls = FP_IMAGE_DEVICE_CLASS(&klass);
    assert(img_cls->img_width == 216);
    assert(img_cls->img_height == 176);

    FpiDeviceGoodix533c dev;
    memset(&dev, 0, sizeof(dev));
    FP_DEVICE(&dev)->ref_count = 1;
    fpi_device_goodix533c_init(&dev);

    /* Open on nonexistent bus 255:255 must report error cleanly without handle leak */
    img_cls->img_open((FpImageDevice *)&dev);
    assert(mock_open_calls == 1);
    assert(dev.handle == NULL);

    /* Activate -> AWAIT_FINGER_ON -> INACTIVE -> AWAIT_FINGER_OFF -> Deactivate -> Close */
    img_cls->activate((FpImageDevice *)&dev);
    assert(mock_activate_calls == 1);

    img_cls->change_state((FpImageDevice *)&dev, FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_ON);
    img_cls->change_state((FpImageDevice *)&dev, FPI_IMAGE_DEVICE_STATE_INACTIVE);
    img_cls->change_state((FpImageDevice *)&dev, FPI_IMAGE_DEVICE_STATE_AWAIT_FINGER_OFF);
    img_cls->deactivate((FpImageDevice *)&dev);
    assert(mock_deactivate_calls == 1);

    img_cls->img_close((FpImageDevice *)&dev);
    assert(mock_close_calls == 1);
    assert(FP_DEVICE(&dev)->ref_count == 1);

    puts("libfprint_mock_lifecycle: OK");
    return 0;
}
