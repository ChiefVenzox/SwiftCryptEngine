#import <Foundation/Foundation.h>
#import "SwiftCryptEngine-Swift.h"

int main(void) {
    @autoreleasepool {
        NSData *message = [@"objc-smoke" dataUsingEncoding:NSUTF8StringEncoding];
        NSData *digest = [SCECrypto sha256:message];
        if (digest.length != 32) {
            fprintf(stderr, "SHA-256 bridge returned %lu bytes\n", (unsigned long)digest.length);
            return 1;
        }
        NSString *encoded = [SCECrypto caesarEncrypt:@"Swift" shift:3];
        if (![[SCECrypto caesarDecrypt:encoded shift:3] isEqualToString:@"Swift"]) {
            fprintf(stderr, "Caesar bridge round trip failed\n");
            return 1;
        }
        NSArray<NSNumber *> *codes = [SCECrypto lzwCompress:@"bridge"];
        NSError *error = nil;
        NSString *plain = [SCECrypto lzwDecompress:codes error:&error];
        if (plain == nil || ![plain isEqualToString:@"bridge"]) {
            fprintf(stderr, "LZW bridge failed: %s\n", error.localizedDescription.UTF8String);
            return 1;
        }
        printf("Objective-C crypto bridge smoke passed\n");
    }
    return 0;
}
