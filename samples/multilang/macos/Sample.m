#import <AppKit/AppKit.h>
#include <inttypes.h>

extern uint64_t native_transform(uint32_t, uint32_t);

static bool parse(const char *s, uint32_t *n) {
    if (!s || !*s || strspn(s, "0123456789") != strlen(s)) return false;
    unsigned long long v = strtoull(s, NULL, 10);
    if (v > UINT32_MAX) return false;
    *n = (uint32_t)v;
    return true;
}

int main(int argc, const char *argv[]) {
    uint32_t x, y;
    if (argc > 1 && strncmp(argv[1], "-psn_", 5)) {
        if (argc != 3 || !parse(argv[1], &x) || !parse(argv[2], &y)) return 64;
        printf("%" PRIu64 "\n", native_transform(x, y));
        return 0;
    }
    @autoreleasepool {
        [NSApplication sharedApplication];
        [NSApp setActivationPolicy:NSApplicationActivationPolicyRegular];
        [NSApp activateIgnoringOtherApps:YES];
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = @"산술 샘플";
        alert.informativeText = @"0부터 4,294,967,295 사이의 정수 두 개를 입력하세요.";
        NSTextField *a = [NSTextField textFieldWithString:@"123"];
        NSTextField *b = [NSTextField textFieldWithString:@"456"];
        NSStackView *inputs = [NSStackView stackViewWithViews:@[a,b]];
        inputs.distribution = NSStackViewDistributionFillEqually;
        inputs.frame = NSMakeRect(0,0,320,26);
        alert.accessoryView = inputs;
        [alert addButtonWithTitle:@"계산"];
        [alert addButtonWithTitle:@"종료"];
        while ([alert runModal] == NSAlertFirstButtonReturn) {
            if (parse(a.stringValue.UTF8String, &x) && parse(b.stringValue.UTF8String, &y))
                alert.informativeText = [NSString stringWithFormat:@"결과  %llu", native_transform(x,y)];
            else alert.informativeText = @"각 칸에 범위 안의 정수를 입력하세요.";
        }
    }
    return 0;
}
