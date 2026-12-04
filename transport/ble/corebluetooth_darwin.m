//go:build darwin && cgo

// CoreBluetooth driver for macOS and iOS. Runs both GATT roles on one
// private serial dispatch queue (no run loop needed) and forwards chunks to
// Go through the callbacks declared in corebluetooth_darwin.h.
//
// Link IDs:
//   "p:<peripheral UUID>"  we are central, connected to a remote peripheral
//   "c:<central UUID>"     we are peripheral, a remote central subscribed

#import <CoreBluetooth/CoreBluetooth.h>
#import <Foundation/Foundation.h>

#include "corebluetooth_darwin.h"

static const NSUInteger kMaxQueuedBytes = 1024 * 1024;

@interface BCLink : NSObject
@property(nonatomic, copy) NSString *linkID;
@property(nonatomic, strong) CBPeripheral *peripheral;         // central role
@property(nonatomic, strong) CBCharacteristic *characteristic; // central role
@property(nonatomic, strong) CBCentral *central;               // peripheral role
@property(nonatomic, strong) NSMutableArray<NSData *> *queue;
@property(nonatomic) NSUInteger queuedBytes;
@end

@implementation BCLink
- (instancetype)init {
  if ((self = [super init])) {
    _queue = [NSMutableArray array];
  }
  return self;
}
@end

@interface BCDriver
    : NSObject <CBCentralManagerDelegate, CBPeripheralManagerDelegate, CBPeripheralDelegate>
@end

@implementation BCDriver {
  uintptr_t _handle;
  dispatch_queue_t _queue;
  CBCentralManager *_central;
  CBPeripheralManager *_peripheralManager;
  CBUUID *_serviceUUID;
  CBUUID *_charUUID;
  NSString *_localName;
  int _maxCentralLinks;
  CBMutableCharacteristic *_characteristic;
  BOOL _serviceAdded;
  BOOL _stopped;
  NSMutableDictionary<NSString *, BCLink *> *_links;
  // Peripherals we are connecting to (must be retained by us).
  NSMutableDictionary<NSUUID *, CBPeripheral *> *_pending;
  NSMutableDictionary<NSUUID *, NSDate *> *_failures;
}

- (instancetype)initWithHandle:(uintptr_t)handle
                       service:(NSString *)service
                characteristic:(NSString *)characteristic
                     localName:(NSString *)localName
               maxCentralLinks:(int)maxCentralLinks {
  if ((self = [super init])) {
    _handle = handle;
    _queue = dispatch_queue_create("to.ella.bitchat.ble", DISPATCH_QUEUE_SERIAL);
    _serviceUUID = [CBUUID UUIDWithString:service];
    _charUUID = [CBUUID UUIDWithString:characteristic];
    _localName = [localName copy];
    _maxCentralLinks = maxCentralLinks;
    _links = [NSMutableDictionary dictionary];
    _pending = [NSMutableDictionary dictionary];
    _failures = [NSMutableDictionary dictionary];
  }
  return self;
}

- (void)log:(NSString *)msg {
  goBCLog(_handle, (char *)[msg UTF8String]);
}

- (void)start {
  if (@available(macOS 10.15, iOS 13.1, *)) {
    // 0 = not determined (a permission prompt is pending), 1 = restricted,
    // 2 = denied, 3 = allowed.
    [self log:[NSString stringWithFormat:@"bluetooth authorization %ld", (long)CBManager.authorization]];
  }
  dispatch_async(_queue, ^{
    if (self->_stopped) return;
    NSDictionary *opts = @{CBCentralManagerOptionShowPowerAlertKey : @NO};
    self->_central = [[CBCentralManager alloc] initWithDelegate:self queue:self->_queue options:opts];
    self->_peripheralManager = [[CBPeripheralManager alloc] initWithDelegate:self
                                                                       queue:self->_queue
                                                                     options:nil];
  });
}

- (void)stop {
  dispatch_sync(_queue, ^{
    self->_stopped = YES;
    if (self->_central.state == CBManagerStatePoweredOn) {
      [self->_central stopScan];
    }
    for (BCLink *link in self->_links.allValues) {
      if (link.peripheral) [self->_central cancelPeripheralConnection:link.peripheral];
    }
    for (CBPeripheral *p in self->_pending.allValues) {
      [self->_central cancelPeripheralConnection:p];
    }
    if (self->_peripheralManager.state == CBManagerStatePoweredOn) {
      [self->_peripheralManager stopAdvertising];
      [self->_peripheralManager removeAllServices];
    }
    [self->_links removeAllObjects];
    [self->_pending removeAllObjects];
    self->_central.delegate = nil;
    self->_peripheralManager.delegate = nil;
  });
}

// Called from Go threads.
- (int)write:(NSString *)linkID data:(NSData *)data {
  __block int rc = 0;
  dispatch_sync(_queue, ^{
    BCLink *link = self->_links[linkID];
    if (!link || self->_stopped) {
      rc = -1;
      return;
    }
    if (link.queuedBytes + data.length > kMaxQueuedBytes) {
      rc = -2;
      return;
    }
    [link.queue addObject:data];
    link.queuedBytes += data.length;
    [self drain:link];
  });
  return rc;
}

- (void)drain:(BCLink *)link {
  while (link.queue.count > 0) {
    NSData *next = link.queue.firstObject;
    if (link.peripheral) {
      if (!link.peripheral.canSendWriteWithoutResponse) return; // resumed by delegate
      [link.peripheral writeValue:next
                forCharacteristic:link.characteristic
                             type:CBCharacteristicWriteWithoutResponse];
    } else if (link.central) {
      BOOL ok = [_peripheralManager updateValue:next
                              forCharacteristic:_characteristic
                           onSubscribedCentrals:@[ link.central ]];
      if (!ok) return; // resumed by peripheralManagerIsReadyToUpdateSubscribers
    } else {
      return;
    }
    [link.queue removeObjectAtIndex:0];
    link.queuedBytes -= next.length;
  }
}

- (void)linkUp:(BCLink *)link mtu:(NSUInteger)mtu {
  [self log:[NSString stringWithFormat:@"link up %@ mtu %lu", link.linkID, (unsigned long)mtu]];
  _links[link.linkID] = link;
  goBCLinkUp(_handle, (char *)[link.linkID UTF8String], (int)mtu);
}

- (void)linkDown:(NSString *)linkID {
  if (_links[linkID]) {
    [self log:[NSString stringWithFormat:@"link down %@", linkID]];
    [_links removeObjectForKey:linkID];
    goBCLinkDown(_handle, (char *)[linkID UTF8String]);
  }
}

- (NSUInteger)centralRoleLinkCount {
  NSUInteger n = 0;
  for (BCLink *l in _links.allValues) {
    if (l.peripheral) n++;
  }
  return n;
}

#pragma mark - Central role

- (void)startScan {
  if (_stopped || _central.state != CBManagerStatePoweredOn) return;
  [_central scanForPeripheralsWithServices:@[ _serviceUUID ]
                                   options:@{CBCentralManagerScanOptionAllowDuplicatesKey : @NO}];
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
  if (central.state == CBManagerStatePoweredOn) {
    [self log:@"central powered on, scanning"];
    [self startScan];
    return;
  }
  [self log:[NSString stringWithFormat:@"central state %ld", (long)central.state]];
  for (BCLink *link in _links.allValues) {
    if (link.peripheral) [self linkDown:link.linkID];
  }
  [_pending removeAllObjects];
}

- (void)centralManager:(CBCentralManager *)central
    didDiscoverPeripheral:(CBPeripheral *)peripheral
        advertisementData:(NSDictionary<NSString *, id> *)advertisementData
                     RSSI:(NSNumber *)RSSI {
  if (_stopped) return;
  NSUUID *uuid = peripheral.identifier;
  NSString *linkID = [@"p:" stringByAppendingString:uuid.UUIDString];
  if (_links[linkID] || _pending[uuid]) return;
  NSDate *failed = _failures[uuid];
  if (failed && -[failed timeIntervalSinceNow] < 30) return;
  if ([self centralRoleLinkCount] + _pending.count >= (NSUInteger)_maxCentralLinks) return;

  [self log:[NSString stringWithFormat:@"discovered %@ rssi %@, connecting", uuid.UUIDString, RSSI]];
  _pending[uuid] = peripheral; // retain
  peripheral.delegate = self;
  [central connectPeripheral:peripheral options:nil];

  // Connection timeout.
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)), _queue, ^{
    if (self->_pending[uuid] && !self->_links[linkID]) {
      [self->_central cancelPeripheralConnection:peripheral];
      [self->_pending removeObjectForKey:uuid];
      self->_failures[uuid] = [NSDate date];
    }
  });
}

- (void)centralManager:(CBCentralManager *)central didConnectPeripheral:(CBPeripheral *)peripheral {
  [peripheral discoverServices:@[ _serviceUUID ]];
}

- (void)centralManager:(CBCentralManager *)central
    didFailToConnectPeripheral:(CBPeripheral *)peripheral
                         error:(NSError *)error {
  [_pending removeObjectForKey:peripheral.identifier];
  _failures[peripheral.identifier] = [NSDate date];
}

- (void)centralManager:(CBCentralManager *)central
    didDisconnectPeripheral:(CBPeripheral *)peripheral
                      error:(NSError *)error {
  [_pending removeObjectForKey:peripheral.identifier];
  [self linkDown:[@"p:" stringByAppendingString:peripheral.identifier.UUIDString]];
  [self startScan];
}

- (void)peripheral:(CBPeripheral *)peripheral didDiscoverServices:(NSError *)error {
  for (CBService *s in peripheral.services) {
    if ([s.UUID isEqual:_serviceUUID]) {
      [peripheral discoverCharacteristics:@[ _charUUID ] forService:s];
      return;
    }
  }
  [_central cancelPeripheralConnection:peripheral];
}

- (void)peripheral:(CBPeripheral *)peripheral
    didDiscoverCharacteristicsForService:(CBService *)service
                                   error:(NSError *)error {
  for (CBCharacteristic *c in service.characteristics) {
    if ([c.UUID isEqual:_charUUID]) {
      [peripheral setNotifyValue:YES forCharacteristic:c];
      return;
    }
  }
  [_central cancelPeripheralConnection:peripheral];
}

- (void)peripheral:(CBPeripheral *)peripheral
    didUpdateNotificationStateForCharacteristic:(CBCharacteristic *)characteristic
                                          error:(NSError *)error {
  if (error || !characteristic.isNotifying) {
    [_central cancelPeripheralConnection:peripheral];
    return;
  }
  [_pending removeObjectForKey:peripheral.identifier];
  BCLink *link = [BCLink new];
  link.linkID = [@"p:" stringByAppendingString:peripheral.identifier.UUIDString];
  link.peripheral = peripheral;
  link.characteristic = characteristic;
  NSUInteger mtu = [peripheral maximumWriteValueLengthForType:CBCharacteristicWriteWithoutResponse];
  [self linkUp:link mtu:mtu];
}

- (void)peripheral:(CBPeripheral *)peripheral
    didUpdateValueForCharacteristic:(CBCharacteristic *)characteristic
                              error:(NSError *)error {
  NSData *value = characteristic.value;
  if (error || value.length == 0) return;
  NSString *linkID = [@"p:" stringByAppendingString:peripheral.identifier.UUIDString];
  goBCData(_handle, (char *)[linkID UTF8String], (void *)value.bytes, (int)value.length);
}

- (void)peripheralIsReadyToSendWriteWithoutResponse:(CBPeripheral *)peripheral {
  BCLink *link = _links[[@"p:" stringByAppendingString:peripheral.identifier.UUIDString]];
  if (link) [self drain:link];
}

#pragma mark - Peripheral role

- (void)peripheralManagerDidUpdateState:(CBPeripheralManager *)pm {
  if (pm.state != CBManagerStatePoweredOn) {
    [self log:[NSString stringWithFormat:@"peripheral state %ld", (long)pm.state]];
    for (BCLink *link in _links.allValues) {
      if (link.central) [self linkDown:link.linkID];
    }
    _serviceAdded = NO;
    return;
  }
  if (_serviceAdded || _stopped) return;
  _characteristic = [[CBMutableCharacteristic alloc]
      initWithType:_charUUID
        properties:CBCharacteristicPropertyRead | CBCharacteristicPropertyWrite |
                   CBCharacteristicPropertyWriteWithoutResponse | CBCharacteristicPropertyNotify
             value:nil
       permissions:CBAttributePermissionsReadable | CBAttributePermissionsWriteable];
  CBMutableService *service = [[CBMutableService alloc] initWithType:_serviceUUID primary:YES];
  service.characteristics = @[ _characteristic ];
  [pm addService:service];
  _serviceAdded = YES;
}

- (void)peripheralManager:(CBPeripheralManager *)pm
            didAddService:(CBService *)service
                    error:(NSError *)error {
  if (error) {
    [self log:[NSString stringWithFormat:@"addService: %@", error]];
    _serviceAdded = NO;
    return;
  }
  NSMutableDictionary *adv = [@{CBAdvertisementDataServiceUUIDsKey : @[ _serviceUUID ]} mutableCopy];
  if (_localName.length > 0) adv[CBAdvertisementDataLocalNameKey] = _localName;
  [pm startAdvertising:adv];
}

- (void)peripheralManagerDidStartAdvertising:(CBPeripheralManager *)pm error:(NSError *)error {
  if (error) {
    [self log:[NSString stringWithFormat:@"advertising failed: %@", error]];
  } else {
    [self log:@"advertising service"];
  }
}

- (void)peripheralManager:(CBPeripheralManager *)pm
                         central:(CBCentral *)central
    didSubscribeToCharacteristic:(CBCharacteristic *)characteristic {
  BCLink *link = [BCLink new];
  link.linkID = [@"c:" stringByAppendingString:central.identifier.UUIDString];
  link.central = central;
  [self linkUp:link mtu:central.maximumUpdateValueLength];
}

- (void)peripheralManager:(CBPeripheralManager *)pm
                             central:(CBCentral *)central
    didUnsubscribeFromCharacteristic:(CBCharacteristic *)characteristic {
  [self linkDown:[@"c:" stringByAppendingString:central.identifier.UUIDString]];
}

- (void)peripheralManager:(CBPeripheralManager *)pm
    didReceiveWriteRequests:(NSArray<CBATTRequest *> *)requests {
  for (CBATTRequest *req in requests) {
    NSData *value = req.value;
    if (value.length == 0) continue;
    NSString *linkID = [@"c:" stringByAppendingString:req.central.identifier.UUIDString];
    goBCData(_handle, (char *)[linkID UTF8String], (void *)value.bytes, (int)value.length);
  }
  if (requests.count > 0) {
    [pm respondToRequest:requests.firstObject withResult:CBATTErrorSuccess];
  }
}

- (void)peripheralManager:(CBPeripheralManager *)pm didReceiveReadRequest:(CBATTRequest *)request {
  request.value = [NSData data];
  [pm respondToRequest:request withResult:CBATTErrorSuccess];
}

- (void)peripheralManagerIsReadyToUpdateSubscribers:(CBPeripheralManager *)pm {
  for (BCLink *link in _links.allValues) {
    if (link.central) [self drain:link];
  }
}

@end

#pragma mark - C bridge

void *bc_new(uintptr_t handle, const char *service, const char *characteristic,
             const char *localName, int maxCentralLinks) {
  @autoreleasepool {
    BCDriver *d = [[BCDriver alloc] initWithHandle:handle
                                           service:[NSString stringWithUTF8String:service]
                                    characteristic:[NSString stringWithUTF8String:characteristic]
                                         localName:[NSString stringWithUTF8String:localName]
                                   maxCentralLinks:maxCentralLinks];
    return (__bridge_retained void *)d;
  }
}

void bc_start(void *driver) {
  @autoreleasepool {
    [(__bridge BCDriver *)driver start];
  }
}

int bc_write(void *driver, const char *link, const void *data, int len) {
  @autoreleasepool {
    NSData *payload = [NSData dataWithBytes:data length:(NSUInteger)len];
    return [(__bridge BCDriver *)driver write:[NSString stringWithUTF8String:link] data:payload];
  }
}

void bc_stop(void *driver) {
  @autoreleasepool {
    [(__bridge BCDriver *)driver stop];
  }
}

void bc_free(void *driver) {
  @autoreleasepool {
    BCDriver *d = (__bridge_transfer BCDriver *)driver;
    (void)d; // released at end of scope
  }
}
