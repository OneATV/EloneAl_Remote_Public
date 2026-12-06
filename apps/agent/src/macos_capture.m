#import <Foundation/Foundation.h>
#import <CoreGraphics/CoreGraphics.h>
#import <dispatch/dispatch.h>
#import <dlfcn.h>
#import <stdint.h>
// Local method declarations avoid a hard link to ScreenCaptureKit on 10.13.
@interface NSObject (ERCapture)
+ (void)getShareableContentExcludingDesktopWindows:(BOOL)exclude onScreenWindowsOnly:(BOOL)only completionHandler:(void (^)(id,NSError *))handler;
- (NSArray *)displays;
- (uint32_t)displayID;
- (instancetype)initWithDisplay:(id)display excludingWindows:(NSArray *)windows;
- (void)setWidth:(size_t)width;
- (void)setHeight:(size_t)height;
- (void)setShowsCursor:(BOOL)show;
+ (void)captureImageWithFilter:(id)filter configuration:(id)configuration completionHandler:(void (^)(CGImageRef,NSError *))handler;
@end
@interface ERImage : NSObject
@property(nonatomic,assign) CGImageRef image;
@end
@implementation ERImage
- (void)dealloc { if(_image) CGImageRelease(_image); }
@end
int er_screen_permission(int request){
    bool (*check)(void)=dlsym(RTLD_DEFAULT,"CGPreflightScreenCaptureAccess");
    bool (*ask)(void)=dlsym(RTLD_DEFAULT,"CGRequestScreenCaptureAccess");
    if(!check) return 1;
    return (request && ask ? ask() : check()) ? 1 : 0;
}
// Safari/WebKit WebP is reliably available on macOS 11+.
// Older hosts originate JPEG; older viewers render JPEG directly.
int er_webkit_webp(void){
    NSOperatingSystemVersion v=[[NSProcessInfo processInfo] operatingSystemVersion];
    return v.majorVersion>=11 ? 1 : 0;
}
int er_capture(uint8_t *out,size_t width,size_t height){
    @autoreleasepool {
        if(!out || !width || !height || !er_screen_permission(0))return 0;
        CGImageRef image=NULL;
        if (@available(macOS 14.0,*)) {
            // Shareable content enumeration is only needed when the display
            // changes, not for each screenshot in a live desktop session.
            static NSLock *captureLock;
            static id cachedFilter=nil, cachedConfig=nil;
            static uint32_t cachedDisplay=0;
            static size_t cachedWidth=0, cachedHeight=0;
            static dispatch_once_t once;
            dispatch_once(&once, ^{captureLock=[NSLock new];});
            [captureLock lock];
            @try {
                uint32_t display=CGMainDisplayID();
                NSBundle *bundle=[NSBundle bundleWithPath:@"/System/Library/Frameworks/ScreenCaptureKit.framework"];
                if(![bundle load])return 0;
                Class content=NSClassFromString(@"SCShareableContent");
                Class filter=NSClassFromString(@"SCContentFilter");
                Class config=NSClassFromString(@"SCStreamConfiguration");
                Class screenshot=NSClassFromString(@"SCScreenshotManager");
                if(!content||!filter||!config||!screenshot)return 0;
                if(!cachedFilter || !cachedConfig || cachedDisplay!=display ||
                   cachedWidth!=width || cachedHeight!=height) {
                    dispatch_semaphore_t listed=dispatch_semaphore_create(0);
                    __block id selected=nil;
                    [content getShareableContentExcludingDesktopWindows:NO
                        onScreenWindowsOnly:YES completionHandler:^(id available,NSError *error){
                        if(!error && available) {
                            for(id d in [available displays]) {
                                if([d displayID]==display){selected=d;break;}
                            }
                        }
                        dispatch_semaphore_signal(listed);
                    }];
                    if(dispatch_semaphore_wait(listed,dispatch_time(DISPATCH_TIME_NOW,4*NSEC_PER_SEC))!=0 || !selected){
                        cachedFilter=nil;cachedConfig=nil;return 0;
                    }
                    cachedFilter=[[filter alloc] initWithDisplay:selected excludingWindows:@[]];
                    cachedConfig=[config new];
                    [cachedConfig setWidth:width];
                    [cachedConfig setHeight:height];
                    [cachedConfig setShowsCursor:YES];
                    cachedDisplay=display;cachedWidth=width;cachedHeight=height;
                }
                dispatch_semaphore_t done=dispatch_semaphore_create(0);
                ERImage *holder=[ERImage new];
                [screenshot captureImageWithFilter:cachedFilter configuration:cachedConfig
                    completionHandler:^(CGImageRef frame,NSError *failure){
                    if(frame&&!failure)holder.image=CGImageRetain(frame);
                    dispatch_semaphore_signal(done);
                }];
                if(dispatch_semaphore_wait(done,dispatch_time(DISPATCH_TIME_NOW,4*NSEC_PER_SEC))!=0 ||
                   !holder.image) {
                    // A display switch or transient screenshot error requires
                    // fresh discovery on the next attempt.
                    cachedFilter=nil;cachedConfig=nil;return 0;
                }
                image=CGImageRetain(holder.image);
            } @finally {
                [captureLock unlock];
            }
        } else {
            CGImageRef (*legacy)(uint32_t)=dlsym(RTLD_DEFAULT,"CGDisplayCreateImage");
            if(legacy)image=legacy(CGMainDisplayID());
        }
        if(!image)return 0;
        CGColorSpaceRef color=CGColorSpaceCreateDeviceRGB();
        CGContextRef context=CGBitmapContextCreate(out,width,height,8,width*4,color,kCGImageAlphaNoneSkipLast|kCGBitmapByteOrder32Big);
        CGColorSpaceRelease(color);
        if(context){CGContextDrawImage(context,CGRectMake(0,0,width,height),image);CGContextRelease(context);}
        CGImageRelease(image);
        return context!=NULL;
    }
}
uint32_t er_screen_width(void){return (uint32_t)CGDisplayPixelsWide(CGMainDisplayID());}
uint32_t er_screen_height(void){return (uint32_t)CGDisplayPixelsHigh(CGMainDisplayID());}

#import <ApplicationServices/ApplicationServices.h>
int er_accessibility(int request){
    if(!request)return AXIsProcessTrusted();
    NSDictionary *options=@{(__bridge NSString *)kAXTrustedCheckOptionPrompt:@YES};
    return AXIsProcessTrustedWithOptions((__bridge CFDictionaryRef)options);
}
int er_post_mouse(uint16_t x,uint16_t y,uint16_t w,uint16_t h,int kind,int button,int value,int drag){
    if(!AXIsProcessTrusted() || w<2 || h<2)return 0;
    CGRect b=CGDisplayBounds(CGMainDisplayID());
    CGPoint p=CGPointMake(b.origin.x+(double)x*b.size.width/w,b.origin.y+(double)y*b.size.height/h);
    CGMouseButton mb=button==2?kCGMouseButtonRight:button==3?kCGMouseButtonCenter:kCGMouseButtonLeft;
    CGEventRef e=NULL;
    if(kind==3||kind==4){
        int32_t delta=value;
        e=CGEventCreateScrollWheelEvent(NULL,kCGScrollEventUnitPixel,2,kind==3?delta:0,kind==4?delta:0);
        if(e)CGEventSetLocation(e,p);
    }else{
        CGEventType type=kCGEventMouseMoved;
        if(kind==1 && drag) {
            mb=drag==2?kCGMouseButtonRight:drag==3?kCGMouseButtonCenter:kCGMouseButtonLeft;
            type=drag==2?kCGEventRightMouseDragged:drag==3?kCGEventOtherMouseDragged:kCGEventLeftMouseDragged;
        }else if(kind==2){
            type=button==2?(value?kCGEventRightMouseDown:kCGEventRightMouseUp):
                 button==3?(value?kCGEventOtherMouseDown:kCGEventOtherMouseUp):
                 (value?kCGEventLeftMouseDown:kCGEventLeftMouseUp);
        }
        e=CGEventCreateMouseEvent(NULL,type,p,mb);
    }
    if(!e)return 0;
    CGEventPost(kCGHIDEventTap,e);CFRelease(e);return 1;
}
int er_post_key(uint16_t code,int down,uint64_t flags){
    if(!AXIsProcessTrusted())return 0;
    CGEventRef e=CGEventCreateKeyboardEvent(NULL,(CGKeyCode)code,down!=0);
    if(!e)return 0;
    CGEventSetFlags(e,(CGEventFlags)flags);
    CGEventPost(kCGHIDEventTap,e);CFRelease(e);return 1;
}

#import <AppKit/AppKit.h>
// NSPasteboard operations are dispatched to the application's main queue.
static void er_on_main(void (^block)(void)){
    if([NSThread isMainThread])block();else dispatch_sync(dispatch_get_main_queue(),block);
}
int64_t er_clip_count(void){
    __block int64_t count=-1;
    er_on_main(^{ @autoreleasepool { count=(int64_t)[NSPasteboard generalPasteboard].changeCount; } });
    return count;
}
int32_t er_clip_read(uint8_t *out,size_t capacity,int64_t *count){
    __block int32_t result=-1;
    er_on_main(^{ @autoreleasepool {
        NSPasteboard *p=[NSPasteboard generalPasteboard];
        NSInteger before=p.changeCount;
        NSString *s=[p stringForType:NSPasteboardTypeString];
        NSData *bytes=[s dataUsingEncoding:NSUTF8StringEncoding];
        if(p.changeCount!=before)return;
        *count=(int64_t)before;
        if(!bytes||bytes.length>capacity)return;
        if(bytes.length)memcpy(out,bytes.bytes,bytes.length);
        result=(int32_t)bytes.length;
    }});
    return result;
}
int64_t er_clip_write(const uint8_t *bytes,size_t len){
    __block int64_t result=-1;
    er_on_main(^{ @autoreleasepool {
        NSString *s=[[NSString alloc] initWithBytes:bytes length:len encoding:NSUTF8StringEncoding];
        if(!s)return;
        NSPasteboard *p=[NSPasteboard generalPasteboard];
        [p clearContents];
        if([p setString:s forType:NSPasteboardTypeString])result=(int64_t)p.changeCount;
    }});
    return result;
}
