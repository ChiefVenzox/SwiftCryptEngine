#import <Foundation/Foundation.h>
#import "SwiftCryptEngine-Swift.h"

// Header-level check that Objective-C can see the inference entry points.
// Runtime generation is covered by the Swift bridge test, which links MLX.
int main(void) {
    if ([SCELanguageModel class] == Nil || [SCETextTokenizer class] == Nil || [SCEGeneration class] == Nil) {
        fprintf(stderr, "Inference classes are missing\n");
        return 1;
    }
    printf("Objective-C inference header exposes SCELanguageModel\n");
    return 0;
}
