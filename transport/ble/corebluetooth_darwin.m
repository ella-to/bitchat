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
#import <TargetConditionals.h>

#include "corebluetooth_darwin.h"

static const NSUInteger kMaxQueuedBytes = 1024 * 1024;

// How many neighbours that went away we keep asking the system for.
static const NSUInteger kMaxAwaited = 8;

// On iOS, an app that declares Bluetooth background modes gets its managers
// preserved: the system goes on scanning, advertising and connecting for it
// while it is suspended, and if it had to end the app for memory, starts it
// again in the background when a neighbour turns up. (A user who swipes the
// app away ends that, until it is opened again.) The app must make its node
// at launch, with the same transport. Returns nil where that is not
// allowed: asking for it without the background mode is an exception.
static NSString *restoreID(NSString *mode, NSString *role) {
#if TARGET_OS_IOS
  NSArray *modes = [NSBundle.mainBundle objectForInfoDictionaryKey:@"UIBackgroundModes"];
  if ([modes isKindOfClass:[NSArray class]] && [modes containsObject:mode]) {
    return [@"to.ella.bitchat.ble." stringByAppendingString:role];
  }
#endif
  return nil;
}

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
  // Neighbours that went away, oldest first: connects without a timeout,
  // which the system completes, waking the app, once they are back.
  NSMutableArray<CBPeripheral *> *_awaited;
  // Peripherals handed back by state restoration, until powered on.
  NSArray<CBPeripheral *> *_restored;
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
    _awaited = [NSMutableArray array];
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
    NSMutableDictionary *copts = [@{CBCentralManagerOptionShowPowerAlertKey : @NO} mutableCopy];
    NSMutableDictionary *popts = [NSMutableDictionary dictionary];
    NSString *cid = restoreID(@"bluetooth-central", @"central");
    NSString *pid = restoreID(@"bluetooth-peripheral", @"peripheral");
    if (cid) copts[CBCentralManagerOptionRestoreIdentifierKey] = cid;
    if (pid) popts[CBPeripheralManagerOptionRestoreIdentifierKey] = pid;
    self->_central = [[CBCentralManager alloc] initWithDelegate:self queue:self->_queue options:copts];
    self->_peripheralManager = [[CBPeripheralManager alloc] initWithDelegate:self
                                                                       queue:self->_queue
                                                                     options:popts];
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
    for (CBPeripheral *p in self->_awaited) {
      [self->_central cancelPeripheralConnection:p];
    }
    if (self->_peripheralManager.state == CBManagerStatePoweredOn) {
      [self->_peripheralManager stopAdvertising];
      [self->_peripheralManager removeAllServices];
    }
    [self->_links removeAllObjects];
    [self->_pending removeAllObjects];
    [self->_awaited removeAllObjects];
    self->_restored = nil;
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

// boost asks for a connection with a short interval while much data moves.
- (void)boost:(NSString *)linkID on:(BOOL)on {
  dispatch_async(_queue, ^{
    BCLink *link = self->_links[linkID];
    if (!link.central || self->_stopped) return;
    [self->_peripheralManager
        setDesiredConnectionLatency:on ? CBPeripheralManagerConnectionLatencyLow
                                       : CBPeripheralManagerConnectionLatencyMedium
                         forCentral:link.central];
    [self log:[NSString stringWithFormat:@"%@ connection for %@", on ? @"fast" : @"ordinary", linkID]];
  });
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

// willRestoreState comes first when the system started the app again for
// Bluetooth: it hands back the neighbours it was connected or connecting to.
#if TARGET_OS_IOS
- (void)centralManager:(CBCentralManager *)central willRestoreState:(NSDictionary<NSString *, id> *)dict {
  _restored = [dict[CBCentralManagerRestoredStatePeripheralsKey] copy];
  for (CBPeripheral *p in _restored) p.delegate = self;
  [self log:[NSString stringWithFormat:@"central restored, %lu peripherals", (unsigned long)_restored.count]];
}
#endif

// adoptRestored takes up the restored neighbours: set up again those still
// connected, go on waiting for the others.
- (void)adoptRestored {
  NSArray<CBPeripheral *> *restored = _restored;
  _restored = nil;
  for (CBPeripheral *p in restored) {
    if (p.state == CBPeripheralStateConnected) {
      _pending[p.identifier] = p;
      [p discoverServices:@[ _serviceUUID ]];
      [self giveUpLater:p];
    } else {
      [self await:p];
    }
  }
}

// await asks the system to connect to a neighbour that went away, whenever
// it is back: there is no timeout, and it wakes a suspended app. Only the
// latest few are kept: phones change their Bluetooth address every quarter
// of an hour or so, and an old one never comes back.
- (void)await:(CBPeripheral *)p {
  if (_stopped || _central.state != CBManagerStatePoweredOn) return;
  [_awaited removeObject:p];
  [_awaited addObject:p];
  p.delegate = self;
  [_central connectPeripheral:p options:nil];
  while (_awaited.count > kMaxAwaited) {
    CBPeripheral *old = _awaited.firstObject;
    [_awaited removeObjectAtIndex:0];
    [_central cancelPeripheralConnection:old];
  }
}

// giveUpLater drops a connection that is not set up in time. A suspended
// app's timers run late, all at once when it wakes: one that has connected
// meanwhile gets its time now.
- (void)giveUpLater:(CBPeripheral *)p {
  NSUUID *uuid = p.identifier;
  CBPeripheralState was = p.state;
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(10 * NSEC_PER_SEC)), _queue, ^{
    if (self->_stopped || self->_pending[uuid] != p) return;
    if (p.state == CBPeripheralStateConnected && was != CBPeripheralStateConnected) {
      [self giveUpLater:p];
      return;
    }
    [self->_pending removeObjectForKey:uuid];
    [self failed:uuid];
    [self->_central cancelPeripheralConnection:p];
  });
}

// failed leaves a neighbour alone for a while, then looks again: a scan
// reports each neighbour once, so without a new scan one that failed would
// not be seen again.
- (void)failed:(NSUUID *)uuid {
  _failures[uuid] = [NSDate date];
  dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)(31 * NSEC_PER_SEC)), _queue, ^{
    [self startScan];
  });
}

- (void)centralManagerDidUpdateState:(CBCentralManager *)central {
  if (central.state == CBManagerStatePoweredOn) {
    [self log:@"central powered on, scanning"];
    [self startScan];
    [self adoptRestored];
    return;
  }
  [self log:[NSString stringWithFormat:@"central state %ld", (long)central.state]];
  for (BCLink *link in _links.allValues) {
    if (link.peripheral) [self linkDown:link.linkID];
  }
  [_pending removeAllObjects];
  [_awaited removeAllObjects]; // the system dropped their connects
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
  [_awaited removeObject:peripheral];
  peripheral.delegate = self;
  [central connectPeripheral:peripheral options:nil];
  [self giveUpLater:peripheral];
}

- (void)centralManager:(CBCentralManager *)central didConnectPeripheral:(CBPeripheral *)peripheral {
  if ([_awaited containsObject:peripheral]) {
    // One we were waiting for is back.
    [self log:[NSString stringWithFormat:@"back in range: %@", peripheral.identifier.UUIDString]];
    [_awaited removeObject:peripheral];
    _pending[peripheral.identifier] = peripheral;
    [self giveUpLater:peripheral];
  }
  [peripheral discoverServices:@[ _serviceUUID ]];
}

- (void)centralManager:(CBCentralManager *)central
    didFailToConnectPeripheral:(CBPeripheral *)peripheral
                         error:(NSError *)error {
  [_pending removeObjectForKey:peripheral.identifier];
  [_awaited removeObject:peripheral];
  [self failed:peripheral.identifier];
}

- (void)centralManager:(CBCentralManager *)central
    didDisconnectPeripheral:(CBPeripheral *)peripheral
                      error:(NSError *)error {
  [_pending removeObjectForKey:peripheral.identifier];
  NSString *linkID = [@"p:" stringByAppendingString:peripheral.identifier.UUIDString];
  BOOL wasLink = _links[linkID] != nil;
  [self linkDown:linkID];
  [self startScan];
  // A neighbour (not a connection of ours that failed): have the system
  // tell us when it is back.
  if (wasLink) [self await:peripheral];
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

// willRestoreState: the system kept our service published and advertised,
// and remote centrals may still be subscribed to it.
#if TARGET_OS_IOS
- (void)peripheralManager:(CBPeripheralManager *)pm willRestoreState:(NSDictionary<NSString *, id> *)dict {
  for (CBMutableService *s in dict[CBPeripheralManagerRestoredStateServicesKey]) {
    if (![s.UUID isEqual:_serviceUUID]) continue;
    for (CBCharacteristic *c in s.characteristics) {
      if (![c.UUID isEqual:_charUUID] || ![c isKindOfClass:[CBMutableCharacteristic class]]) continue;
      _characteristic = (CBMutableCharacteristic *)c;
      _serviceAdded = YES;
    }
  }
  [self log:[NSString stringWithFormat:@"peripheral restored, service %d", _serviceAdded]];
}
#endif

// adoptSubscribers takes up the centrals subscribed before the app was
// started again.
- (void)adoptSubscribers {
  for (CBCentral *central in _characteristic.subscribedCentrals) {
    NSString *linkID = [@"c:" stringByAppendingString:central.identifier.UUIDString];
    if (_links[linkID]) continue;
    BCLink *link = [BCLink new];
    link.linkID = linkID;
    link.central = central;
    [self linkUp:link mtu:central.maximumUpdateValueLength];
  }
}

- (void)advertise:(CBPeripheralManager *)pm {
  NSMutableDictionary *adv = [@{CBAdvertisementDataServiceUUIDsKey : @[ _serviceUUID ]} mutableCopy];
  if (_localName.length > 0) adv[CBAdvertisementDataLocalNameKey] = _localName;
  [pm startAdvertising:adv];
}

- (void)peripheralManagerDidUpdateState:(CBPeripheralManager *)pm {
  if (pm.state != CBManagerStatePoweredOn) {
    [self log:[NSString stringWithFormat:@"peripheral state %ld", (long)pm.state]];
    for (BCLink *link in _links.allValues) {
      if (link.central) [self linkDown:link.linkID];
    }
    _serviceAdded = NO;
    return;
  }
  if (_stopped) return;
  if (_serviceAdded) { // restored
    [self adoptSubscribers];
    if (!pm.isAdvertising) [self advertise:pm];
    return;
  }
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
  [self advertise:pm];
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

void bc_boost(void *driver, const char *link, int on) {
  @autoreleasepool {
    [(__bridge BCDriver *)driver boost:[NSString stringWithUTF8String:link] on:on != 0];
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
