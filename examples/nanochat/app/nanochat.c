/*
 * nanochat.c -- NanoChat: chat with Claude on an iPod nano 7th generation
 * (iOS 4.2.1, "iOS on iPod nano" project).
 *
 * Written in plain C on top of the Objective-C runtime (objc_msgSend), the same way as
 * n31_ui_tweak.c in the iOSOniPodNano repo -- no iOS SDK and no Xcode needed:
 * clang -target armv6-apple-ios4.0 + ld64.
 *
 * Flow:
 *   1. First launch: setup screen -- Anthropic API key and model.
 *      Stored in NSUserDefaults (plist in /var/mobile/Library/Preferences).
 *   2. Chat: text field (Send = send) + scrolling transcript.
 *      The app talks DIRECTLY to the API over HTTPS (NSURLConnection; TLS 1.2/1.3 is
 *      provided by the port's libn31tls.dylib), so no relay server is needed.
 *   Commands: /new -- new conversation, /key -- back to settings (change key/model).
 *
 * iOS 4 has no NSJSONSerialization (added in iOS 5), so JSON is built and parsed by hand.
 */
#include <stdint.h>
#include <stddef.h>

typedef void *id;
typedef void *Class;
typedef void *SEL;
typedef void *IMP;
typedef signed char BOOL;

typedef struct { float x, y; } CGPoint;
typedef struct { float w, h; } CGSize;
typedef struct { CGPoint origin; CGSize size; } CGRect;
typedef struct { unsigned int location, length; } NSRange;

extern Class objc_getClass(const char *name);
extern Class objc_allocateClassPair(Class superclass, const char *name, size_t extraBytes);
extern void objc_registerClassPair(Class cls);
extern SEL sel_registerName(const char *name);
extern id objc_msgSend(id self, SEL op, ...);
extern void objc_msgSend_stret(void *out, id self, SEL op, ...);
extern int class_addMethod(Class cls, SEL name, IMP imp, const char *types);
extern void _exit(int status);
extern int strcmp(const char *a, const char *b);
extern unsigned long strlen(const char *s);
extern char *strstr(const char *a, const char *b);
extern void *malloc(unsigned long n);
extern void free(void *p);

/* UIKit is linked normally (LC_LOAD_DYLIB), not dlopen'ed: the port's libn31ui.dylib tweak
 * (DYLD_INSERT_LIBRARIES) checks objc_getClass("UIApplication") in its constructor and
 * disables itself if UIKit isn't loaded yet -> 320 px keyboard cut off on the 240 px screen. */
extern int UIApplicationMain(int argc, char **argv, id principalClassName, id delegateClassName);

/* ---- ObjC message helpers (ARMv6: structs >4 bytes are returned via *_stret) ---- */
#define S(name)                 sel_registerName(name)
#define C(name)                 ((id)objc_getClass(name))
#define MSG(o, s)               ((id (*)(id, SEL))objc_msgSend)((o), S(s))
#define MSG1(o, s, a)           ((id (*)(id, SEL, id))objc_msgSend)((o), S(s), (id)(a))
#define MSG2(o, s, a, b)        ((id (*)(id, SEL, id, id))objc_msgSend)((o), S(s), (id)(a), (id)(b))
#define MSG3(o, s, a, b, c)     ((id (*)(id, SEL, id, id, id))objc_msgSend)((o), S(s), (id)(a), (id)(b), (id)(c))
#define MSG4(o, s, a, b, c, d)  ((id (*)(id, SEL, id, id, id, id))objc_msgSend)((o), S(s), (id)(a), (id)(b), (id)(c), (id)(d))
#define MSG5(o, s, a, b, c, d, e) \
    ((id (*)(id, SEL, id, id, id, id, id))objc_msgSend)((o), S(s), (id)(a), (id)(b), (id)(c), (id)(d), (id)(e))
#define MSG_INT(o, s, v)        ((id (*)(id, SEL, int))objc_msgSend)((o), S(s), (v))
#define MSG_ID_INT(o, s, a, v)  ((id (*)(id, SEL, id, int))objc_msgSend)((o), S(s), (id)(a), (v))
#define MSG_ID_SEL_INT(o, s, a, sel, v) \
    ((id (*)(id, SEL, id, SEL, int))objc_msgSend)((o), S(s), (id)(a), (sel), (v))
#define MSG_SEL_ID_INT(o, s, sel, a, v) \
    ((id (*)(id, SEL, SEL, id, int))objc_msgSend)((o), S(s), (sel), (id)(a), (v))
#define MSG_SEL_ID(o, s, sel, a) ((id (*)(id, SEL, SEL, id))objc_msgSend)((o), S(s), (sel), (id)(a))
#define MSG_RECT(o, s, r)       ((id (*)(id, SEL, CGRect))objc_msgSend)((o), S(s), (r))
#define MSG_FLOAT(o, s, f)      ((id (*)(id, SEL, float))objc_msgSend)((o), S(s), (f))
#define MSG_DOUBLE(o, s, d)     ((id (*)(id, SEL, double))objc_msgSend)((o), S(s), (d))
#define MSG_RANGE(o, s, r)      ((id (*)(id, SEL, NSRange))objc_msgSend)((o), S(s), (r))
#define MSG_UINT_RET(o, s)      ((unsigned int (*)(id, SEL))objc_msgSend)((o), S(s))
#define MSG_INT_RET(o, s)       ((int (*)(id, SEL))objc_msgSend)((o), S(s))
#define MSG_CSTR(o, s)          ((const char *(*)(id, SEL))objc_msgSend)((o), S(s))
#define MSG_IDX(o, s, i)        ((id (*)(id, SEL, unsigned int))objc_msgSend)((o), S(s), (i))

static id STR(const char *utf8) { return MSG1(C("NSString"), "stringWithUTF8String:", utf8); }

static CGRect R(float x, float y, float w, float h) {
    CGRect r; r.origin.x = x; r.origin.y = y; r.size.w = w; r.size.h = h; return r;
}

/* UIKit/Foundation constants from iOS 4 */
enum {
    UIReturnKeySend = 7,
    UIReturnKeyDone = 9,
    UITextBorderStyleRoundedRect = 3,
    UITextAutocorrectionTypeNo = 1,
    UITextAutocapitalizationTypeNone = 0,
    UIKeyboardTypeASCIICapable = 1,
    UIButtonTypeRoundedRect = 1,
    UIControlStateNormal = 0,
    UIControlEventTouchUpInside = 1 << 6,
    UIViewAutoresizingFlexibleWidth = 1 << 1,
    UIViewAutoresizingFlexibleHeight = 1 << 4,
    NSUTF8StringEncoding = 4,
};

#define DEFAULT_MODEL  "claude-haiku-5-5"

#define MAX_TOKENS     "500"
#define HISTORY_ITEMS  24   /* last 12 question/answer pairs */
#define SYSTEM_PROMPT \
    "You are chatting with the user on a 7th generation iPod nano with a 240x432 px " \
    "screen and a tiny keyboard. Keep answers short (usually 1-4 sentences), plain text: " \
    "no markdown, headings, tables, bullet lists or emoji. " \
    "Reply in the language the user writes in."

/* ---- app state (single window, so globals are enough) ---- */
static id g_self, g_window;
static id g_setupView, g_keyField, g_modelField;  /* setup screen */
static id g_chatView, g_field, g_log, g_transcript;      /* chat screen */
static id g_history;                                      /* NSMutableArray: user, assistant, user, ... */
static int g_busy;
static float g_W, g_H;

/* ========================= settings (NSUserDefaults) ========================= */

static id defaults(void) { return MSG(C("NSUserDefaults"), "standardUserDefaults"); }
static id pref(const char *key) { return MSG1(defaults(), "stringForKey:", STR(key)); }
static void set_pref(const char *key, id val) {
    MSG2(defaults(), "setObject:forKey:", val, STR(key));
    MSG(defaults(), "synchronize");
}
static int has_key(void) {
    id k = pref("apiKey");
    return k && MSG_UINT_RET(k, "length") > 10;
}

/* ============================== JSON (by hand) ============================== */

/* Text -> quoted JSON string literal. UTF-8 bytes pass through unchanged (valid JSON). */
static id json_quote(id nsText)
{
    const unsigned char *s = (const unsigned char *)MSG_CSTR(nsText, "UTF8String");
    unsigned long n = strlen((const char *)s);
    char *out = (char *)malloc(n * 6 + 3), *o = out;
    static const char hex[] = "0123456789abcdef";
    *o++ = '"';
    for (unsigned long i = 0; i < n; i++) {
        unsigned char c = s[i];
        if (c == '"' || c == '\\') { *o++ = '\\'; *o++ = (char)c; }
        else if (c == '\n') { *o++ = '\\'; *o++ = 'n'; }
        else if (c == '\r') { *o++ = '\\'; *o++ = 'r'; }
        else if (c == '\t') { *o++ = '\\'; *o++ = 't'; }
        else if (c < 0x20) {
            *o++ = '\\'; *o++ = 'u'; *o++ = '0'; *o++ = '0';
            *o++ = hex[c >> 4]; *o++ = hex[c & 15];
        } else *o++ = (char)c;
    }
    *o++ = '"'; *o = 0;
    id res = STR(out);
    free(out);
    return res;
}

static int hexval(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static unsigned int read_u4(const char *p) {
    unsigned int v = 0;
    for (int i = 0; i < 4; i++) { int h = hexval(p[i]); if (h < 0) return 0xFFFD; v = (v << 4) | (unsigned)h; }
    return v;
}
static char *put_utf8(char *o, unsigned int cp) {
    if (cp < 0x80) *o++ = (char)cp;
    else if (cp < 0x800) { *o++ = (char)(0xC0 | (cp >> 6)); *o++ = (char)(0x80 | (cp & 63)); }
    else if (cp < 0x10000) {
        *o++ = (char)(0xE0 | (cp >> 12)); *o++ = (char)(0x80 | ((cp >> 6) & 63)); *o++ = (char)(0x80 | (cp & 63));
    } else {
        *o++ = (char)(0xF0 | (cp >> 18)); *o++ = (char)(0x80 | ((cp >> 12) & 63));
        *o++ = (char)(0x80 | ((cp >> 6) & 63)); *o++ = (char)(0x80 | (cp & 63));
    }
    return o;
}

/* Finds the first  "key": "..."  after the given marker (the key is passed with its colon so
 * it can't match a value such as "type":"text") and returns the decoded text (NSString) or NULL. */
static id json_string_after(const char *json, const char *after, const char *key)
{
    const char *p = json;
    if (after) { p = strstr(p, after); if (!p) return 0; }
    p = strstr(p, key);
    if (!p) return 0;
    p += strlen(key);
    while (*p == ' ' || *p == ':' || *p == '\n' || *p == '\r' || *p == '\t') p++;
    if (*p != '"') return 0;  /* e.g. "content": null */
    p++;
    char *out = (char *)malloc(strlen(p) + 1), *o = out;
    while (*p && *p != '"') {
        if (*p != '\\') { *o++ = *p++; continue; }
        p++;
        switch (*p) {
        case 'n': *o++ = '\n'; p++; break;
        case 't': *o++ = '\t'; p++; break;
        case 'r': p++; break;
        case 'b': case 'f': p++; break;
        case 'u': {
            unsigned int cp = read_u4(p + 1); p += 5;
            if (cp >= 0xD800 && cp <= 0xDBFF && p[0] == '\\' && p[1] == 'u') {
                unsigned int lo = read_u4(p + 2);
                if (lo >= 0xDC00 && lo <= 0xDFFF) { cp = 0x10000 + ((cp - 0xD800) << 10) + (lo - 0xDC00); p += 6; }
            }
            if (cp >= 0x10000) break;  /* emoji etc. -- old UIKit can't draw them anyway */
            o = put_utf8(o, cp);
            break;
        }
        default: if (*p) *o++ = *p++; break;   /* \" \\ \/ */
        }
    }
    *o = 0;
    id res = STR(out);
    free(out);
    return res;
}

/* Request body: system prompt + history + the new user message. */
static id build_body(id model, id prompt)
{
    id body = MSG(C("NSMutableString"), "string");
    unsigned int n = MSG_UINT_RET(g_history, "count");
    unsigned int start = n > HISTORY_ITEMS ? n - HISTORY_ITEMS : 0;
    if (start & 1) start++;  /* always start with a user message */

    MSG3(body, "appendFormat:", STR("{\"model\":%@,\"max_tokens\":" MAX_TOKENS ",\"system\":%@,\"messages\":["),
         json_quote(model), json_quote(STR(SYSTEM_PROMPT)));
    for (unsigned int i = start; i < n; i++) {
        id text = MSG_IDX(g_history, "objectAtIndex:", i);
        MSG3(body, "appendFormat:", STR("{\"role\":\"%@\",\"content\":%@},"),
             STR((i & 1) ? "assistant" : "user"), json_quote(text));
    }
    MSG2(body, "appendFormat:", STR("{\"role\":\"user\",\"content\":%@}]}"), json_quote(prompt));
    return body;
}

/* ============================ chat screen ============================ */

static void append_line(const char *prefix, id text)
{
    id line = MSG3(C("NSString"), "stringWithFormat:", STR("%@%@\n\n"), STR(prefix), text);
    MSG1(g_transcript, "appendString:", line);
    MSG1(g_log, "setText:", g_transcript);
    NSRange end; end.location = MSG_UINT_RET(g_transcript, "length"); end.length = 0;
    if (end.location > 0) end.location -= 1;
    MSG_RANGE(g_log, "scrollRangeToVisible:", end);
}

static void set_network_spinner(int on)
{
    MSG_INT(MSG(C("UIApplication"), "sharedApplication"), "setNetworkActivityIndicatorVisible:", on);
}

/* Background thread: HTTPS to the API. Argument: prompt. Result -> gotReply: [prompt, reply, "1"/"0"] */
static void worker(id self, SEL _cmd, id prompt)
{
    id pool = MSG(MSG(C("NSAutoreleasePool"), "alloc"), "init");

    id key = pref("apiKey");
    id model = pref("model");
    if (!model || MSG_UINT_RET(model, "length") == 0) model = STR(DEFAULT_MODEL);

    id url = MSG1(C("NSURL"), "URLWithString:", STR("https://api.anthropic.com/v1/messages"));
    id req = MSG1(C("NSMutableURLRequest"), "requestWithURL:", url);
    MSG1(req, "setHTTPMethod:", STR("POST"));
    MSG_DOUBLE(req, "setTimeoutInterval:", 120.0);  /* NSTimeInterval = double; TLS on ARMv6 can be slow */
    MSG2(req, "setValue:forHTTPHeaderField:", STR("application/json"), STR("Content-Type"));
    MSG2(req, "setValue:forHTTPHeaderField:", key, STR("x-api-key"));
    MSG2(req, "setValue:forHTTPHeaderField:", STR("2023-06-01"), STR("anthropic-version"));
    id body = build_body(model, prompt);
    MSG1(req, "setHTTPBody:", MSG_INT(body, "dataUsingEncoding:", NSUTF8StringEncoding));

    id resp = 0, err = 0;
    id data = ((id (*)(id, SEL, id, id *, id *))objc_msgSend)(
        C("NSURLConnection"), S("sendSynchronousRequest:returningResponse:error:"), req, &resp, &err);

    id reply = 0;
    int ok = 0;
    if (data) {
        id raw = MSG(MSG_ID_INT(MSG(C("NSString"), "alloc"), "initWithData:encoding:", data, NSUTF8StringEncoding),
                     "autorelease");
        const char *json = raw ? MSG_CSTR(raw, "UTF8String") : "";
        int status = resp ? MSG_INT_RET(resp, "statusCode") : 0;
        if (status == 200) {
            reply = json_string_after(json, "\"content\"", "\"text\":");
            ok = reply != 0;
            if (!ok) reply = STR("(could not read the response)");
        } else {
            id msg = json_string_after(json, "\"error\"", "\"message\":");
            reply = MSG3(C("NSString"), "stringWithFormat:", STR("[API error %d] %@"),
                         (id)(intptr_t)status, msg ? msg : STR("unknown error"));
            if (status == 401) reply = MSG1(reply, "stringByAppendingString:", STR("\nWrong key? Type /key."));
        }
    } else {
        id desc = err ? MSG(err, "localizedDescription") : STR("no response");
        reply = MSG2(C("NSString"), "stringWithFormat:", STR("[network error] %@\nIs Bluetooth/hotspot connected?"), desc);
    }

    id result = MSG4(C("NSArray"), "arrayWithObjects:", prompt, reply, STR(ok ? "1" : "0"), 0);
    MSG_SEL_ID_INT(self, "performSelectorOnMainThread:withObject:waitUntilDone:", S("gotReply:"), result, 0);
    MSG(pool, "release");
}

static void got_reply(id self, SEL _cmd, id result)
{
    id prompt = MSG_IDX(result, "objectAtIndex:", 0);
    id reply  = MSG_IDX(result, "objectAtIndex:", 1);
    int ok = strcmp(MSG_CSTR(MSG_IDX(result, "objectAtIndex:", 2), "UTF8String"), "1") == 0;
    g_busy = 0;
    set_network_spinner(0);
    if (ok) {
        MSG1(g_history, "addObject:", prompt);
        MSG1(g_history, "addObject:", reply);
        append_line("Claude: ", reply);
    } else {
        append_line("", reply);
    }
}

static void show_setup(void);

static void start_new_chat(void)
{
    MSG(g_history, "removeAllObjects");
    MSG1(g_transcript, "setString:", STR(""));
    id model = pref("model");
    append_line("", MSG2(C("NSString"), "stringWithFormat:",
        STR("NanoChat -- Claude (%@).\n/new = new chat, /key = settings."),
        model ? model : STR(DEFAULT_MODEL)));
}

/* Send in chat */
static void chat_send(id self)
{
    id text = MSG(g_field, "text");
    if (!text || MSG_UINT_RET(text, "length") == 0 || g_busy) return;
    text = MSG(MSG(text, "copy"), "autorelease");
    MSG1(g_field, "setText:", STR(""));

    const char *t = MSG_CSTR(text, "UTF8String");
    if (strcmp(t, "/new") == 0) { start_new_chat(); return; }
    if (strcmp(t, "/key") == 0) { show_setup(); return; }

    append_line("You: ", text);
    g_busy = 1;
    set_network_spinner(1);
    MSG_SEL_ID(self, "performSelectorInBackground:withObject:", S("worker:"), text);
}

static void build_chat_view(void)
{
    float statusH = 20.0f, fieldH = 31.0f, pad = 4.0f;
    g_chatView = MSG_RECT(MSG(C("UIView"), "alloc"), "initWithFrame:", R(0, 0, g_W, g_H));
    MSG_INT(g_chatView, "setAutoresizingMask:", UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight);

    g_field = MSG_RECT(MSG(C("UITextField"), "alloc"), "initWithFrame:",
                       R(pad, statusH + pad, g_W - 2 * pad, fieldH));
    MSG_INT(g_field, "setBorderStyle:", UITextBorderStyleRoundedRect);
    MSG_INT(g_field, "setReturnKeyType:", UIReturnKeySend);
    MSG_INT(g_field, "setAutocorrectionType:", UITextAutocorrectionTypeNo);
    MSG_INT(g_field, "setEnablesReturnKeyAutomatically:", 1);
    MSG_INT(g_field, "setAutoresizingMask:", UIViewAutoresizingFlexibleWidth);
    MSG1(g_field, "setPlaceholder:", STR("Type a message..."));
    MSG1(g_field, "setDelegate:", g_self);

    float logY = statusH + fieldH + 2 * pad;
    g_log = MSG_RECT(MSG(C("UITextView"), "alloc"), "initWithFrame:", R(0, logY, g_W, g_H - logY));
    MSG_INT(g_log, "setEditable:", 0);
    MSG_INT(g_log, "setAutoresizingMask:", UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight);
    MSG1(g_log, "setFont:", MSG_FLOAT(C("UIFont"), "systemFontOfSize:", 13.0f));

    MSG1(g_chatView, "addSubview:", g_log);
    MSG1(g_chatView, "addSubview:", g_field);
}

static void show_chat(void)
{
    if (g_setupView) MSG(g_setupView, "removeFromSuperview");
    if (!g_chatView) build_chat_view();
    MSG1(g_window, "addSubview:", g_chatView);
    start_new_chat();
    MSG(g_field, "becomeFirstResponder");
}

/* ============================ setup screen ============================ */

static id make_label(const char *text, CGRect frame, float size)
{
    id l = MSG_RECT(MSG(C("UILabel"), "alloc"), "initWithFrame:", frame);
    MSG1(l, "setText:", STR(text));
    MSG1(l, "setFont:", MSG_FLOAT(C("UIFont"), "systemFontOfSize:", size));
    MSG_INT(l, "setNumberOfLines:", 0);
    MSG1(l, "setBackgroundColor:", MSG(C("UIColor"), "clearColor"));
    return l;
}

static id make_field(const char *placeholder, CGRect frame, int returnKey)
{
    id f = MSG_RECT(MSG(C("UITextField"), "alloc"), "initWithFrame:", frame);
    MSG_INT(f, "setBorderStyle:", UITextBorderStyleRoundedRect);
    MSG_INT(f, "setAutocorrectionType:", UITextAutocorrectionTypeNo);
    MSG_INT(f, "setAutocapitalizationType:", UITextAutocapitalizationTypeNone);
    MSG_INT(f, "setKeyboardType:", UIKeyboardTypeASCIICapable);
    MSG_INT(f, "setReturnKeyType:", returnKey);
    MSG_INT(f, "setAutoresizingMask:", UIViewAutoresizingFlexibleWidth);
    MSG1(f, "setFont:", MSG_FLOAT(C("UIFont"), "systemFontOfSize:", 13.0f));
    MSG1(f, "setPlaceholder:", STR(placeholder));
    MSG1(f, "setDelegate:", g_self);
    return f;
}

static void save_tapped(id self, SEL _cmd, id sender)
{
    id ws = MSG(C("NSCharacterSet"), "whitespaceAndNewlineCharacterSet");
    id key = MSG1(MSG(g_keyField, "text"), "stringByTrimmingCharactersInSet:", ws);
    id model = MSG1(MSG(g_modelField, "text"), "stringByTrimmingCharactersInSet:", ws);

    if (!key || MSG_UINT_RET(key, "length") < 10) {
        id alert = MSG5(MSG(C("UIAlertView"), "alloc"), "initWithTitle:message:delegate:cancelButtonTitle:otherButtonTitles:",
                        STR("No key"), STR("Enter your API key to start chatting."), 0, STR("OK"), 0);
        MSG(alert, "show");
        MSG(alert, "release");
        return;
    }
    if (!model || MSG_UINT_RET(model, "length") == 0) model = STR(DEFAULT_MODEL);
    set_pref("apiKey", key);
    set_pref("model", model);
    MSG(g_keyField, "resignFirstResponder");
    MSG(g_modelField, "resignFirstResponder");
    show_chat();
}

static void build_setup_view(void)
{
    float pad = 8.0f, w = g_W - 2 * pad, y = 24.0f;
    g_setupView = MSG_RECT(MSG(C("UIView"), "alloc"), "initWithFrame:", R(0, 0, g_W, g_H));
    MSG_INT(g_setupView, "setAutoresizingMask:", UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight);
    MSG1(g_setupView, "setBackgroundColor:", MSG(C("UIColor"), "groupTableViewBackgroundColor"));

    MSG1(g_setupView, "addSubview:", make_label("NanoChat: enter your Anthropic API key", R(pad, y, w, 18), 13.0f));
    y += 24;

    g_keyField = make_field("Anthropic key (sk-ant-...)", R(pad, y, w, 30), UIReturnKeyDone);
    MSG1(g_setupView, "addSubview:", g_keyField);
    y += 36;

    g_modelField = make_field("Model", R(pad, y, w, 30), UIReturnKeyDone);
    MSG1(g_setupView, "addSubview:", g_modelField);
    y += 38;

    id btn = MSG_INT(C("UIButton"), "buttonWithType:", UIButtonTypeRoundedRect);
    MSG_RECT(btn, "setFrame:", R(pad, y, w, 34));
    MSG_INT(btn, "setAutoresizingMask:", UIViewAutoresizingFlexibleWidth);
    MSG_ID_INT(btn, "setTitle:forState:", STR("Save and chat"), UIControlStateNormal);
    MSG_ID_SEL_INT(btn, "addTarget:action:forControlEvents:", g_self, S("saveTapped:"), UIControlEventTouchUpInside);
    MSG1(g_setupView, "addSubview:", btn);
    y += 40;

    MSG1(g_setupView, "addSubview:", make_label(
        "The key stays on this iPod only. Change it by typing /key in the chat.",
        R(pad, y, w, 32), 11.0f));
}

static void show_setup(void)
{
    if (g_chatView) MSG(g_chatView, "removeFromSuperview");
    if (!g_setupView) build_setup_view();

    id key = pref("apiKey");
    MSG1(g_keyField, "setText:", key ? key : STR(""));
    id model = pref("model");
    MSG1(g_modelField, "setText:", model ? model : STR(DEFAULT_MODEL));

    MSG1(g_window, "addSubview:", g_setupView);
    MSG(g_keyField, "becomeFirstResponder");
}

/* ---- UITextFieldDelegate: Return ---- */
static BOOL should_return(id self, SEL _cmd, id field)
{
    if (field == g_field) { chat_send(self); return 0; }
    if (field == g_keyField) { MSG(g_modelField, "becomeFirstResponder"); return 0; }
    MSG(field, "resignFirstResponder");   /* model field: hide the keyboard so the button is visible */
    return 0;
}

/* ---- UIApplicationDelegate ---- */
static BOOL did_finish(id self, SEL _cmd, id app, id opts)
{
    g_self = self;
    CGRect b;
    objc_msgSend_stret(&b, MSG(C("UIScreen"), "mainScreen"), S("bounds"));
    g_W = b.size.w; g_H = b.size.h;

    g_window = MSG_RECT(MSG(C("UIWindow"), "alloc"), "initWithFrame:", b);
    MSG1(g_window, "setBackgroundColor:", MSG(C("UIColor"), "whiteColor"));
    g_transcript = MSG(MSG(C("NSMutableString"), "alloc"), "init");
    g_history = MSG(MSG(C("NSMutableArray"), "alloc"), "init");
    MSG(g_window, "makeKeyAndVisible");

    if (has_key()) show_chat();
    else show_setup();
    return 1;
}

int main(int argc, char **argv)
{
    id pool = MSG(MSG(C("NSAutoreleasePool"), "alloc"), "init");

    Class cls = objc_allocateClassPair(objc_getClass("NSObject"), "NanoChatDelegate", 0);
    class_addMethod(cls, S("application:didFinishLaunchingWithOptions:"), (IMP)did_finish, "c@:@@");
    class_addMethod(cls, S("textFieldShouldReturn:"), (IMP)should_return, "c@:@");
    class_addMethod(cls, S("worker:"), (IMP)worker, "v@:@");
    class_addMethod(cls, S("gotReply:"), (IMP)got_reply, "v@:@");
    class_addMethod(cls, S("saveTapped:"), (IMP)save_tapped, "v@:@");
    objc_registerClassPair(cls);

    int rc = UIApplicationMain(argc, argv, 0, STR("NanoChatDelegate"));
    MSG(pool, "release");
    return rc;
}

/* Entry point without crt1.o (like n31_bluetool_xpc.c): argc/argv from the stack -> main */
__asm__(
    ".text\n"
    ".align 2\n"
    ".globl __start\n"
    "__start:\n"
    "  ldr r0, [sp, #0]\n"
    "  add r1, sp, #4\n"
    "  bic sp, sp, #7\n"
    "  bl _main\n"
    "  bl __exit\n"
);
