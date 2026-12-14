// C bridge between Go and the Objective-C CoreBluetooth driver.
#ifndef BITCHAT_COREBLUETOOTH_H
#define BITCHAT_COREBLUETOOTH_H

#include <stdint.h>

// Driver lifecycle (implemented in corebluetooth_darwin.m).
void *bc_new(uintptr_t handle, const char *service, const char *characteristic,
             const char *localName, int maxCentralLinks);
void bc_start(void *driver);
// Returns 0 on success, -1 unknown link, -2 queue full.
int bc_write(void *driver, const char *link, const void *data, int len);
// Asks for a fast (short interval) or an ordinary connection.
void bc_boost(void *driver, const char *link, int on);
void bc_stop(void *driver);
void bc_free(void *driver);

// Callbacks into Go (implemented in corebluetooth_darwin.go via //export).
extern void goBCLinkUp(uintptr_t handle, char *link, int mtu);
extern void goBCLinkDown(uintptr_t handle, char *link);
extern void goBCData(uintptr_t handle, char *link, void *data, int len);
extern void goBCLog(uintptr_t handle, char *msg);

#endif
