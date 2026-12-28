// AntunesQishuiTweak — 给 Antunes 用的汽水音乐听歌时长同步插件（仅汽水音乐）
// 0.1.0：首个版本——
//        a) 播放监听：swizzle -[MPNowPlayingInfoCenter setNowPlayingInfo:] + 0.5s
//           定时器轮询（不拦截 NSURLSession，不影响 Antunes 自身播放与登录请求）；
//           用 CACurrentMediaTime() 真实时钟分段结算：<5s 误触不报、曲长封顶、
//           暂停报增量、切歌/播完报余量；即使播完前 rate=0 先占满 reportedSeconds，
//           切歌/播满时仍补发 audio_over(finished/next) + audio_finish +
//           player_metrics(finish)（复刻 CodaDurationTweak v0.6.14 修复）；
//        b) 账号凭证只读 Antunes 自己的存储：主存储 Keychain
//           service=com.antunes.extraplatforms / account=saved-extra-accounts.v1
//           （JSON 数组 [SavedRecord]，platform=="qishui"），按 UserDefaults
//           antunes.extraplatforms.activeID.v1 优先匹配激活的汽水账号，否则取第一条
//           含 sessionid/cookie 的汽水记录；兜底 Keychain service=com.antunes.music-accounts /
//           account=qishui.session.v1（Antunes ProviderCredentialDefaults 的真实存储位置），
//           并兼容 UserDefaults.standard 同名 key；凭证值只进请求，绝不进日志；
//        c) 曲目匹配：Antunes 内播放的歌按「歌名 + 歌手」调 /luna/pc/search/track
//           匹配汽水 track_id，本地缓存（正值 90 天 / 无匹配 12 小时缓存）；
//           签名机不签搜索路径时，搜索请求自动改用 Antunes 内置公开签名协议；
//        d) 汽水上报链路完全复用 CodaDurationTweak 已实机验证涨总时长的方案：
//           开播 mcs applog(audio_play) → 最近播放 → mcheck（非阻塞）→
//           /luna/pc/action(play, scene_name=track_reco)；首次进度 player_metrics(progressed)；
//           结算 mcs audio_over / audio_finish / player_metrics(finish) +
//           /luna/pc/feed/song-tab(played_media) + usage_statistics tick；mcs 不带 Cookie、
//           user_type=12、user_vip_status=1、PC 真机指纹 device_id=3515564171222387 /
//           iid=3515564171226483；待补队列落盘、发送前失败阶梯退避 10s→30s→60s 翻倍封顶；
//        e) 外部签名机配置复用 AuqarX/coda-duration-tweak 的 signer-url.txt：
//           先查 commits/main 拿最新 40 位 SHA，再拉不可变 SHA 路径（raw.githubusercontent.com
//           + ghfast.top 兜底），绕开 main 分支 CDN 缓存；拉到新地址后原地重签；
//        f) 只保留汽水音乐上报与设置/日志界面：任意页面双指轻点或双指长按(0.8s)打开面板，
//           支持汽水同步开关、签名机地址/token 查看与手动刷新、日志筛选/简易模式/复制。
//           NSUserDefaults key 全部 aqt.* 前缀，类名全部 AQT 前缀，避免与宿主或其它插件冲突。
//
// 宿主存储事实（Anyu1014/Antunes 5.5 源码核对）：
//   - ExtraPlatformAuthStore.swift：keychainService = "com.antunes.extraplatforms"、
//     savedAccountsAccount = "saved-extra-accounts.v1"、activeIDKey =
//     "antunes.extraplatforms.activeID.v1"；
//   - MusicPlatform.swift ProviderCredentialDefaults：Keychain service =
//     "com.antunes.music-accounts"，account = "qishui.session.v1"，值为 JSON 字典；
//   - QishuiMusicAPI.swift：search 走 GET /luna/pc/search/track（需动态签名）。

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <MediaPlayer/MediaPlayer.h>
#import <Security/Security.h>
#import <objc/runtime.h>
#import <os/log.h>
#import <CommonCrypto/CommonDigest.h>
#import <QuartzCore/QuartzCore.h>
#import <math.h>

static NSString *const AQTVersion = @"0.1.0";

// 签名机配置固定发布位置（复用 AuqarX/coda-duration-tweak 的 signer-url.txt，第一行地址、第二行 token）。
static NSString *const AQTSignerCommitSHAAPI =
    @"https://api.github.com/repos/AuqarX/coda-duration-tweak/commits/main?t=%lld";
static NSString *const AQTSignerURLSourceRawSHA =
    @"https://raw.githubusercontent.com/AuqarX/coda-duration-tweak/%@/signer-url.txt";
static NSString *const AQTSignerURLSourceGhfastSHA =
    @"https://ghfast.top/https://raw.githubusercontent.com/AuqarX/coda-duration-tweak/%@/signer-url.txt";
static NSString *const AQTSignerURLSourceAPI =
    @"https://api.github.com/repos/AuqarX/coda-duration-tweak/contents/signer-url.txt?ref=main&t=%lld";
static NSString *const AQTSignerURLSourceRaw =
    @"https://raw.githubusercontent.com/AuqarX/coda-duration-tweak/main/signer-url.txt?t=%lld";
static NSString *const AQTSignerURLSourceGhfast =
    @"https://ghfast.top/https://raw.githubusercontent.com/AuqarX/coda-duration-tweak/main/signer-url.txt?t=%lld";

// 汽水 PC 4.0.0 真机指纹（12-27 晚抓包实测可入账，与 CodaDurationTweak v0.6.15 一致）。
static NSString *const AQTQishuiFixedDeviceID = @"3515564171222387";
static NSString *const AQTQishuiFixedInstallID = @"3515564171226483";

// Antunes 凭证存储常量（Anyu1014/Antunes 5.5 源码核对）。
static NSString *const AQTKeychainServiceExtra = @"com.antunes.extraplatforms";
static NSString *const AQTKeychainAccountExtra = @"saved-extra-accounts.v1";
static NSString *const AQTActiveExtraIDKey = @"antunes.extraplatforms.activeID.v1";
static NSString *const AQTKeychainServiceMusic = @"com.antunes.music-accounts";
static NSString *const AQTQishuiSessionKey = @"qishui.session.v1";

// 搜索请求兜底：Antunes 内置公开默认签名器（SodaM 默认值，见 Antunes QishuiPlayback.swift）。
// 本插件主签名机只允许 song-tab/action/mcheck 路径；搜索路径被拒时仅搜索请求改用这里。
static NSString *const AQTSodaMSignerURL = @"http://103.236.75.83:8899/sign";
static NSString *const AQTSodaMSignerToken = @"b356ad402bc31ee9e5a99cfdbf41eaa39961a562251c3359";

// ---------------------------------------------------------------- 日志

static dispatch_queue_t AQTLogQueue(void) {
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ queue = dispatch_queue_create("antunes.qishui.tweak.log", DISPATCH_QUEUE_SERIAL); });
    return queue;
}

static dispatch_queue_t AQTQishuiQueue(void) {
    static dispatch_queue_t queue;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ queue = dispatch_queue_create("antunes.qishui.tweak.qishui", DISPATCH_QUEUE_SERIAL); });
    return queue;
}

static NSString *AQTDirectory(void) {
    NSString *support = NSSearchPathForDirectoriesInDomains(NSApplicationSupportDirectory, NSUserDomainMask, YES).firstObject;
    NSString *dir = [support stringByAppendingPathComponent:@"AntunesQishuiTweak"];
    [[NSFileManager defaultManager] createDirectoryAtPath:dir withIntermediateDirectories:YES attributes:nil error:nil];
    return dir;
}

static NSString *AQTLogPath(void) {
    return [AQTDirectory() stringByAppendingPathComponent:@"log.txt"];
}

static NSString *AQTSearchCachePath(void) {
    return [AQTDirectory() stringByAppendingPathComponent:@"search-cache.json"];
}

// 同步开关与简易日志（NSUserDefaults 持久化，默认开/简易；key 全部 aqt.*）。
static BOOL AQTBoolDefault(NSString *key, BOOL fallback) {
    id value = [NSUserDefaults.standardUserDefaults objectForKey:key];
    return value ? [value boolValue] : fallback;
}
static BOOL AQTQishuiSyncEnabled(void) { return AQTBoolDefault(@"aqt.qishuiSync", YES); }
static BOOL AQTSimpleLogEnabled(void) { return AQTBoolDefault(@"aqt.simpleLog", YES); }

static void AQTLog(NSString *format, ...) NS_FORMAT_FUNCTION(1, 2);
static void AQTLog(NSString *format, ...) {
    va_list args;
    va_start(args, format);
    NSString *message = [[NSString alloc] initWithFormat:format arguments:args];
    va_end(args);
    static NSDateFormatter *formatter;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        formatter = [[NSDateFormatter alloc] init];
        formatter.dateFormat = @"yyyy-MM-dd HH:mm:ss.SSS";
        formatter.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    });
    NSString *line = [NSString stringWithFormat:@"%@ %@\n", [formatter stringFromDate:[NSDate date]], message];
    os_log(OS_LOG_DEFAULT, "[AntunesQishuiTweak] %{public}s", line.UTF8String);
    dispatch_async(AQTLogQueue(), ^{
        NSString *path = AQTLogPath();
        NSFileManager *fm = NSFileManager.defaultManager;
        NSDictionary *attrs = [fm attributesOfItemAtPath:path error:nil];
        if (attrs.fileSize > 512 * 1024) { // 轮转一份旧日志
            NSString *old = [path stringByAppendingString:@".old"];
            [fm removeItemAtPath:old error:nil];
            [fm moveItemAtPath:path toPath:old error:nil];
        }
        NSFileHandle *handle = [NSFileHandle fileHandleForWritingAtPath:path];
        if (!handle) {
            [line writeToFile:path atomically:YES encoding:NSUTF8StringEncoding error:nil];
            return;
        }
        [handle seekToEndOfFile];
        [handle writeData:[line dataUsingEncoding:NSUTF8StringEncoding]];
        [handle closeFile];
    });
}

// ---------------------------------------------------------------- 通用小工具

static NSString *AQTStringValue(id value) {
    if ([value isKindOfClass:[NSString class]] && [(NSString *)value length] > 0) return value;
    if ([value isKindOfClass:[NSNumber class]]) return [(NSNumber *)value stringValue];
    return nil;
}

static id AQTFindJSONValue(id node, NSString *key, NSInteger depth) {
    if (!node || depth > 6) return nil;
    if ([node isKindOfClass:[NSDictionary class]]) {
        NSDictionary *dict = (NSDictionary *)node;
        if (dict[key]) return dict[key];
        for (id value in dict.allValues) {
            id found = AQTFindJSONValue(value, key, depth + 1);
            if (found) return found;
        }
    } else if ([node isKindOfClass:[NSArray class]]) {
        for (id value in (NSArray *)node) {
            id found = AQTFindJSONValue(value, key, depth + 1);
            if (found) return found;
        }
    }
    return nil;
}

// URL query 值百分号编码（只留字母数字与 -._~）。
static NSString *AQTQueryEncoded(NSString *value) {
    if (![value isKindOfClass:[NSString class]]) return @"";
    NSMutableCharacterSet *allowed = [NSMutableCharacterSet alphanumericCharacterSet];
    [allowed addCharactersInString:@"-._~"];
    return [value stringByAddingPercentEncodingWithAllowedCharacters:allowed] ?: @"";
}

// 匹配用规范化：小写、只保留字母/数字（含汉字），去掉空白与标点。
static NSString *AQTNormalizeMatchText(NSString *text) {
    if (![text isKindOfClass:[NSString class]] || !text.length) return @"";
    NSMutableString *out = [NSMutableString stringWithCapacity:text.length];
    NSCharacterSet *alnum = NSCharacterSet.alphanumericCharacterSet;
    [text enumerateSubstringsInRange:NSMakeRange(0, text.length)
                             options:NSStringEnumerationByComposedCharacterSequences
                          usingBlock:^(NSString *substring, NSRange substringRange, NSRange enclosingRange, BOOL *stop) {
        if (!substring.length) return;
        BOOL keep = YES;
        for (NSUInteger i = 0; i < substring.length; i++) {
            unichar ch = [substring characterAtIndex:i];
            if (![alnum longCharacterIsMember:ch]) { keep = NO; break; }
        }
        if (keep) [out appendString:substring.lowercaseString];
    }];
    return out;
}

static NSString *AQTFirstArtist(NSString *artist) {
    if (!artist.length) return @"";
    NSArray<NSString *> *parts = [artist componentsSeparatedByCharactersInSet:
        [NSCharacterSet characterSetWithCharactersInString:@"/、&,，;；"]];
    for (NSString *part in parts) {
        NSString *trimmed = [part stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
        if (trimmed.length) return trimmed;
    }
    return artist;
}

static NSString *AQTSearchCacheKey(NSString *title, NSString *artist) {
    return [NSString stringWithFormat:@"%@|%@", AQTNormalizeMatchText(title), AQTNormalizeMatchText(artist)];
}

// Antunes 开启「系统播放器歌词」（iOS 默认开）时发布给系统的 nowPlaying 是：
//   MPMediaItemPropertyTitle  = 当前正在唱的那句歌词（无歌词时回退歌名）；
//   MPMediaItemPropertyArtist = "歌名 — 歌手"（空格 + em dash U+2014 + 空格）。
// 关闭歌词时 Title = 歌名、Artist = 歌手。这里统一还原出稳定的歌名与歌手，
// 避免歌词逐句变化被当成切歌。返回 YES 表示命中「歌名 — 歌手」形态。
static BOOL AQTSplitAntunesNowPlaying(NSString *rawTitle, NSString *rawArtist,
                                      NSString **outTitle, NSString **outArtist) {
    NSString *artist = [rawArtist isKindOfClass:[NSString class]] ? rawArtist : @"";
    NSString *title = [rawTitle isKindOfClass:[NSString class]] ? rawTitle : @"";
    NSRange sep = [artist rangeOfString:@" — " options:NSBackwardsSearch];
    if (sep.location != NSNotFound) {
        NSCharacterSet *ws = NSCharacterSet.whitespaceAndNewlineCharacterSet;
        NSString *songTitle = [[artist substringToIndex:sep.location] stringByTrimmingCharactersInSet:ws];
        NSString *artistLine = [[artist substringFromIndex:sep.location + sep.length] stringByTrimmingCharactersInSet:ws];
        if (songTitle.length) {
            if (outTitle) *outTitle = songTitle;
            if (outArtist) *outArtist = artistLine;
            return YES;
        }
    }
    if (outTitle) *outTitle = title;
    if (outArtist) *outArtist = artist;
    return NO;
}

// 搜索回包展开为候选数组：result_groups[].data[].entity.track_wrapper.track / entity.track。
static NSArray<NSDictionary *> *AQTSearchCandidatesFromResponse(id parsed) {
    NSMutableArray<NSDictionary *> *out = [NSMutableArray array];
    if (![parsed isKindOfClass:[NSDictionary class]]) return out;
    NSArray *groups = ((NSDictionary *)parsed)[@"result_groups"];
    if (![groups isKindOfClass:[NSArray class]]) return out;
    for (id group in groups) {
        if (![group isKindOfClass:[NSDictionary class]]) continue;
        NSArray *items = ((NSDictionary *)group)[@"data"];
        if (![items isKindOfClass:[NSArray class]]) continue;
        for (id item in items) {
            if (![item isKindOfClass:[NSDictionary class]]) continue;
            NSDictionary *resource = item;
            NSDictionary *entity = [resource[@"entity"] isKindOfClass:[NSDictionary class]]
                ? resource[@"entity"] : resource;
            NSDictionary *wrapper = [entity[@"track_wrapper"] isKindOfClass:[NSDictionary class]]
                ? entity[@"track_wrapper"] : nil;
            NSDictionary *track = [wrapper[@"track"] isKindOfClass:[NSDictionary class]]
                ? wrapper[@"track"]
                : ([entity[@"track"] isKindOfClass:[NSDictionary class]] ? entity[@"track"] : nil);
            if (!track) continue;
            NSString *tid = AQTStringValue(track[@"id"]);
            if (!tid.length) continue;
            NSString *name = AQTStringValue(track[@"name"]) ?: @"";
            NSMutableArray<NSString *> *artists = [NSMutableArray array];
            id artistList = track[@"artists"];
            if ([artistList isKindOfClass:[NSArray class]]) {
                for (id artistItem in (NSArray *)artistList) {
                    if (![artistItem isKindOfClass:[NSDictionary class]]) continue;
                    NSDictionary *a = artistItem;
                    NSString *an = AQTStringValue(a[@"name"]);
                    if (!an.length) an = AQTStringValue(a[@"simple_display_name"]);
                    if (!an.length && [a[@"user_info"] isKindOfClass:[NSDictionary class]]) {
                        an = AQTStringValue(((NSDictionary *)a[@"user_info"])[@"nickname"]);
                    }
                    if (an.length) [artists addObject:an];
                }
            }
            double durationMS = 0;
            NSString *durationText = AQTStringValue(track[@"duration"]) ?: AQTStringValue(track[@"duration_ms"]);
            if (durationText.length) durationMS = [durationText doubleValue];
            [out addObject:@{@"id": tid, @"name": name,
                             @"artists": artists, @"durationMS": @(durationMS)}];
        }
    }
    return out;
}

// 候选打分挑最稳的一条：歌名精确匹配 + 歌手命中（或原唱信息为空），时长差太多视为不同版本剔除。
static NSString *AQTPickBestCandidate(NSArray<NSDictionary *> *candidates,
                                      NSString *title, NSString *artist, NSTimeInterval duration) {
    NSString *targetTitle = AQTNormalizeMatchText(title);
    NSString *targetArtist = AQTNormalizeMatchText(artist);
    if (!targetTitle.length) return nil;
    NSString *bestID = nil;
    double bestScore = 0;
    for (NSDictionary *cand in candidates) {
        NSString *candID = AQTStringValue(cand[@"id"]);
        NSString *candTitle = AQTNormalizeMatchText(cand[@"name"]);
        if (!candID.length || !candTitle.length) continue;
        double titleScore = 0;
        if ([candTitle isEqualToString:targetTitle]) {
            titleScore = 100;
        } else if (targetTitle.length >= 2 && candTitle.length >= 2 &&
                   ([candTitle containsString:targetTitle] || [targetTitle containsString:candTitle])) {
            titleScore = 55;
        }
        if (titleScore <= 0) continue;
        NSArray<NSString *> *artistNames = [cand[@"artists"] isKindOfClass:[NSArray class]]
            ? cand[@"artists"] : @[];
        NSString *candArtist = AQTNormalizeMatchText([artistNames componentsJoinedByString:@""]);
        double artistScore = 0;
        if (targetArtist.length && candArtist.length) {
            if ([candArtist isEqualToString:targetArtist]) {
                artistScore = 60;
            } else if ([candArtist containsString:targetArtist] || [targetArtist containsString:candArtist]) {
                artistScore = 40;
            } else {
                for (NSString *name in artistNames) {
                    NSString *n = AQTNormalizeMatchText(name);
                    if (!n.length) continue;
                    if ([n isEqualToString:targetArtist] || [targetArtist containsString:n]) {
                        artistScore = MAX(artistScore, 45);
                        break;
                    }
                }
            }
        } else if (!targetArtist.length) {
            artistScore = 10;
        }
        double candDuration = [cand[@"durationMS"] doubleValue] / 1000.0;
        double durationScore = 0;
        if (candDuration > 0 && duration > 0) {
            double diff = fabs(candDuration - duration);
            if (diff > 20) continue; // 时长差太多，多半是另一个版本
            if (diff <= 2) durationScore = 20;
            else if (diff <= 6) durationScore = 10;
        }
        BOOL titleExact = titleScore >= 100;
        BOOL artistOK = artistScore >= 40;
        BOOL acceptable = (titleExact && (artistOK || targetArtist.length == 0))
            || (titleScore >= 55 && artistOK);
        if (!acceptable) continue;
        double score = titleScore + artistScore + durationScore;
        if (score > bestScore) {
            bestScore = score;
            bestID = candID;
        }
    }
    return bestID;
}

// 凭证规范化：key 转小写并映射 user_id/session_id；只收非空字符串值。
static NSDictionary<NSString *, NSString *> *AQTNormalizedCredentialMap(id raw) {
    NSMutableDictionary<NSString *, NSString *> *out = [NSMutableDictionary dictionary];
    if (![raw isKindOfClass:[NSDictionary class]]) return out;
    for (id key in (NSDictionary *)raw) {
        if (![key isKindOfClass:[NSString class]]) continue;
        NSString *lower = [(NSString *)key lowercaseString];
        if ([lower isEqualToString:@"user_id"]) lower = @"userid";
        if ([lower isEqualToString:@"session_id"]) lower = @"sessionid";
        NSString *value = AQTStringValue(((NSDictionary *)raw)[key]);
        if (value.length) out[lower] = value;
    }
    return out;
}

static BOOL AQTQishuiCredsUsable(NSDictionary<NSString *, NSString *> *cred) {
    return cred[@"cookie"].length > 0 || cred[@"sessionid"].length > 0;
}

// 读 Keychain 通用密码项并 JSON 解析；只返回对象，不打印值。
static id AQTKeychainJSONObject(NSString *service, NSString *account, OSStatus *outStatus) {
    NSDictionary *query = @{
        (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService: service,
        (__bridge id)kSecAttrAccount: account,
        (__bridge id)kSecReturnData: @YES,
        (__bridge id)kSecMatchLimit: (__bridge id)kSecMatchLimitOne,
    };
    CFTypeRef result = NULL;
    OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
    if (outStatus) *outStatus = status;
    if (status != errSecSuccess || !result) {
        if (result) CFRelease(result);
        return nil;
    }
    NSData *data = (__bridge_transfer NSData *)result;
    if (!data.length) return nil;
    return [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
}

// ---------------------------------------------------------------- 观察者声明

@interface AQTObserver : NSObject
@property (nonatomic, strong) NSString *identityKey;
@property (nonatomic, strong) NSString *trackTitle;
@property (nonatomic, strong) NSString *trackArtist;
@property (nonatomic, assign) NSTimeInterval duration;
@property (nonatomic, assign) NSTimeInterval stateElapsed;
@property (nonatomic, assign) BOOL playing;
@property (nonatomic, assign) NSTimeInterval anchorTime; // CACurrentMediaTime，0=无锚点（暂停/未播）
@property (nonatomic, assign) NSTimeInterval accumulatedSeconds;
@property (nonatomic, assign) NSInteger reportedSeconds;
@property (nonatomic, assign) BOOL startReported;
@property (nonatomic, assign) BOOL progressReported;
@property (nonatomic, assign) BOOL finishReported;
@property (nonatomic, assign) BOOL sessionClosed;
@property (nonatomic, strong) NSString *qishuiTrackID;
@property (nonatomic, assign) NSUInteger trackGeneration;
@property (nonatomic, strong) NSTimer *pollTimer;
@property (nonatomic, strong) NSString *lastQishuiResult;
@property (nonatomic, assign) BOOL flushingQishuiPending;
@property (nonatomic, strong) NSArray<NSString *> *credentialSummary;
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSDictionary *> *searchCache;
@property (nonatomic, assign) BOOL searchCacheLoaded;
+ (instancetype)shared;
- (void)start;
- (NSString *)statusSummary;
- (BOOL)qishuiLoggedIn;
- (void)recordStatsPlatform:(NSString *)platform seconds:(NSInteger)seconds trackKey:(NSString *)trackKey;
- (NSDictionary *)statsForPlatform:(NSString *)platform;
- (void)qishuiAutoFillSignerConfigWithCompletion:(void (^)(void))completion;
- (void)qishuiManualRefreshSignerConfigWithCompletion:(void (^)(void))completion;
@end

@interface AQTObserver ()
- (void)enumerateCredentials;
- (NSDictionary<NSString *, NSString *> *)currentQishuiCredentials;
- (NSDictionary *)qishuiHTTP:(NSMutableURLRequest *)request;
- (NSDictionary *)qishuiHTTP:(NSMutableURLRequest *)request timeout:(NSTimeInterval)timeout;
- (NSString *)qishuiDeviceID;
- (NSString *)qishuiInstallID;
- (NSString *)qishuiSessionID;
- (NSTimeInterval)qishuiLaunchUptime;
- (double)qishuiLaunchDurationMS;
- (NSInteger)qishuiNextReportCount;
- (NSString *)qishuiCommonQueryWithDeviceID:(NSString *)deviceID;
- (NSString *)qishuiCookieHeaderWithCredentials:(NSDictionary<NSString *, NSString *> *)credentials;
- (NSDictionary *)qishuiApplogEvent:(NSString *)event params:(NSDictionary *)params;
- (NSDictionary *)qishuiMediaParams:(NSString *)trackID;
- (NSArray<NSDictionary *> *)qishuiEventsForSegment:(NSDictionary *)segment;
- (void)qishuiApplyStubToRequest:(NSMutableURLRequest *)request bodyData:(NSData *)bodyData;
- (NSString *)qishuiSanitizedBodySummary:(NSData *)data;
- (BOOL)qishuiFillBuiltInTokenIfNeeded;
- (BOOL)qishuiRefreshSignerConfigForce:(BOOL)force overwriteToken:(BOOL)overwriteToken;
- (BOOL)qishuiApplySignatureToRequest:(NSMutableURLRequest *)request bodyData:(NSData *)bodyData
                        allowRefresh:(BOOL)allowRefresh retried:(BOOL)retried logFailure:(BOOL)logFailure;
- (BOOL)qishuiApplySignatureToRequest:(NSMutableURLRequest *)request bodyData:(NSData *)bodyData;
- (BOOL)aqt_applySodaMSignatureToRequest:(NSMutableURLRequest *)request;
- (BOOL)sendQishuiPlayedMediaForSegment:(NSDictionary *)segment
                            credentials:(NSDictionary<NSString *, NSString *> *)credentials
                               deviceID:(NSString *)deviceID;
- (void)qishuiTryMcheckForSegment:(NSDictionary *)segment
                      credentials:(NSDictionary<NSString *, NSString *> *)credentials
                         deviceID:(NSString *)deviceID;
- (BOOL)sendQishuiPlayActionForSegment:(NSDictionary *)segment
                           credentials:(NSDictionary<NSString *, NSString *> *)credentials
                              deviceID:(NSString *)deviceID;
- (void)qishuiLogMusicWallWithCredentials:(NSDictionary<NSString *, NSString *> *)credentials
                                 deviceID:(NSString *)deviceID;
- (NSDictionary *)sendQishuiSegment:(NSDictionary *)segment;
- (NSString *)qishuiPendingPath;
- (NSMutableArray<NSDictionary *> *)qishuiPendingSegments;
- (void)saveQishuiPendingSegments:(NSArray<NSDictionary *> *)segments;
- (void)enqueueQishuiSegment:(NSDictionary *)segment;
- (void)settleQishuiSegmentFinal:(BOOL)final completed:(BOOL)completed;
- (void)flushQishuiPendingSegments;
- (NSInteger)qishuiDailyReportedSeconds;
- (void)addQishuiDailyReportedSeconds:(NSInteger)seconds;
- (NSString *)dailyDateKey;
- (void)accumulateListening;
- (void)maybeReportStart;
- (void)maybeReportProgress;
- (void)resolveQishuiTrackForCurrentSong;
- (NSString *)searchQishuiTrackForTitle:(NSString *)title artist:(NSString *)artist duration:(NSTimeInterval)duration;
- (void)pollNowPlaying;
- (void)processNowPlayingInfo:(NSDictionary *)info;
- (void)loadSearchCacheIfNeeded;
- (void)saveSearchCache;
- (NSString *)cachedTrackIDForKey:(NSString *)key;
- (void)storeTrackID:(NSString *)trackID forKey:(NSString *)key;
@end

@implementation AQTObserver

+ (instancetype)shared {
    static AQTObserver *instance;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ instance = [[AQTObserver alloc] init]; });
    return instance;
}

- (NSString *)statusSummary {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    BOOL signerReady = [defaults stringForKey:@"aqt.signerURL"].length > 0
        && [defaults stringForKey:@"aqt.signerToken"].length > 0;
    return [NSString stringWithFormat:
        @"版本 %@\n当前歌曲：%@ — %@\n时长 %.0fs，进度 %.0fs\n播放中：%@\n匹配曲目：%@\n"
        @"汽水同步：%@，待补 %lu 段，最近结果 %@\n汽水账号：%@\n签名机：%@\n凭证：\n%@",
        AQTVersion,
        self.trackTitle ?: @"（无）", self.trackArtist ?: @"",
        self.duration, self.stateElapsed,
        self.playing ? @"是" : @"否",
        self.qishuiTrackID.length ? self.qishuiTrackID : @"（未匹配）",
        AQTQishuiSyncEnabled() ? @"开" : @"关",
        (unsigned long)[self qishuiPendingSegments].count,
        self.lastQishuiResult ?: @"（暂无）",
        [self qishuiLoggedIn] ? @"已连接" : @"未登录",
        signerReady ? @"已配置" : @"未配置",
        self.credentialSummary.count ? [self.credentialSummary componentsJoinedByString:@"\n"] : @"（未枚举到）"];
}

// 本机累计统计：汽水累计秒数/歌曲数（按 trackKey 去重）/最近上报时间，落 NSUserDefaults（aqt.*）。
- (void)recordStatsPlatform:(NSString *)platform seconds:(NSInteger)seconds trackKey:(NSString *)trackKey {
    if (seconds <= 0) return;
    @synchronized (self) {
        NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
        NSString *prefix = [NSString stringWithFormat:@"aqt.stats.%@.", platform];
        [defaults setInteger:[defaults integerForKey:[prefix stringByAppendingString:@"seconds"]] + seconds
                      forKey:[prefix stringByAppendingString:@"seconds"]];
        if (trackKey.length) {
            NSMutableArray<NSString *> *seen = [[defaults arrayForKey:[prefix stringByAppendingString:@"seen"]] mutableCopy]
                ?: [NSMutableArray array];
            if (![seen containsObject:trackKey]) {
                [seen addObject:trackKey];
                if (seen.count > 5000) [seen removeObjectsInRange:NSMakeRange(0, seen.count - 5000)];
                [defaults setObject:seen forKey:[prefix stringByAppendingString:@"seen"]];
                [defaults setInteger:[defaults integerForKey:[prefix stringByAppendingString:@"songs"]] + 1
                              forKey:[prefix stringByAppendingString:@"songs"]];
            }
        }
        NSString *today = [self dailyDateKey];
        BOOL sameDay = [[defaults stringForKey:[prefix stringByAppendingString:@"todayDate"]] isEqualToString:today];
        [defaults setObject:today forKey:[prefix stringByAppendingString:@"todayDate"]];
        [defaults setInteger:(sameDay ? [defaults integerForKey:[prefix stringByAppendingString:@"todaySeconds"]] : 0) + seconds
                      forKey:[prefix stringByAppendingString:@"todaySeconds"]];
        [defaults setDouble:NSDate.date.timeIntervalSince1970
                     forKey:[prefix stringByAppendingString:@"lastAt"]];
    }
}

- (NSDictionary *)statsForPlatform:(NSString *)platform {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSString *prefix = [NSString stringWithFormat:@"aqt.stats.%@.", platform];
    BOOL sameDay = [[defaults stringForKey:[prefix stringByAppendingString:@"todayDate"]] isEqualToString:[self dailyDateKey]];
    return @{@"seconds": @([defaults integerForKey:[prefix stringByAppendingString:@"seconds"]]),
             @"todaySeconds": @(sameDay ? [defaults integerForKey:[prefix stringByAppendingString:@"todaySeconds"]] : 0),
             @"songs": @([defaults integerForKey:[prefix stringByAppendingString:@"songs"]]),
             @"lastAt": @([defaults doubleForKey:[prefix stringByAppendingString:@"lastAt"]])};
}

#pragma mark - 凭证读取（Antunes 存储，只读；值绝不进日志）

// 每次上报现读 Antunes 存储：按 activeID 优先匹配激活的汽水记录，否则第一条可用汽水记录，
// 再逐级退回 Keychain qishui.session.v1 与 UserDefaults 同名 key。读不到返回 nil。
- (NSDictionary<NSString *, NSString *> *)currentQishuiCredentials {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    id parsed = AQTKeychainJSONObject(AQTKeychainServiceExtra, AQTKeychainAccountExtra, NULL);
    if ([parsed isKindOfClass:[NSArray class]]) {
        NSString *activeID = [defaults stringForKey:AQTActiveExtraIDKey] ?: @"";
        NSDictionary<NSString *, NSString *> *activeQishui = nil;
        NSDictionary<NSString *, NSString *> *firstQishui = nil;
        for (id entry in (NSArray *)parsed) {
            if (![entry isKindOfClass:[NSDictionary class]]) continue;
            NSDictionary *record = entry;
            NSString *platform = [record[@"platform"] isKindOfClass:[NSString class]] ? record[@"platform"] : @"";
            if (![platform isEqualToString:@"qishui"]) continue;
            NSDictionary<NSString *, NSString *> *cred = AQTNormalizedCredentialMap(record[@"credentials"]);
            if (!AQTQishuiCredsUsable(cred)) continue;
            if (!firstQishui) firstQishui = cred;
            NSString *rid = [record[@"id"] isKindOfClass:[NSString class]] ? record[@"id"] : @"";
            if (activeID.length && [rid isEqualToString:activeID]) activeQishui = cred;
        }
        if (activeQishui) return activeQishui;
        if (firstQishui) return firstQishui;
    }
    // 兜底 1：Antunes ProviderCredentialDefaults 的真实存储（Keychain com.antunes.music-accounts）。
    id sessionObj = AQTKeychainJSONObject(AQTKeychainServiceMusic, AQTQishuiSessionKey, NULL);
    NSDictionary<NSString *, NSString *> *cred = AQTNormalizedCredentialMap(sessionObj);
    if (AQTQishuiCredsUsable(cred)) return cred;
    // 兜底 2：兼容 UserDefaults.standard 同 key（字典或 JSON data 形态）。
    id defaultsObj = [defaults objectForKey:AQTQishuiSessionKey];
    if ([defaultsObj isKindOfClass:[NSData class]]) {
        id parsedDefaults = [NSJSONSerialization JSONObjectWithData:(NSData *)defaultsObj options:0 error:nil];
        cred = AQTNormalizedCredentialMap(parsedDefaults);
        if (AQTQishuiCredsUsable(cred)) return cred;
    }
    cred = AQTNormalizedCredentialMap(defaultsObj);
    if (AQTQishuiCredsUsable(cred)) return cred;
    return nil;
}

// 已登录汽水判定：Antunes 汽水凭证含 cookie 或 sessionid。
- (BOOL)qishuiLoggedIn {
    return [self currentQishuiCredentials] != nil;
}

// 启动枚举一次：只记条数、平台名、key 名，绝不记 userID/sessionid/cookie 值。
- (void)enumerateCredentials {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSMutableArray<NSString *> *summary = [NSMutableArray array];
    OSStatus status = noErr;
    id parsed = AQTKeychainJSONObject(AQTKeychainServiceExtra, AQTKeychainAccountExtra, &status);
    if ([parsed isKindOfClass:[NSArray class]]) {
        NSArray *records = parsed;
        NSMutableDictionary<NSString *, NSNumber *> *platformCounts = [NSMutableDictionary dictionary];
        NSMutableSet<NSString *> *qishuiKeyNames = [NSMutableSet set];
        NSUInteger qishuiCount = 0;
        NSString *activeID = [defaults stringForKey:AQTActiveExtraIDKey] ?: @"";
        BOOL activeIsQishui = NO;
        for (id entry in records) {
            if (![entry isKindOfClass:[NSDictionary class]]) continue;
            NSDictionary *record = entry;
            NSString *platform = [record[@"platform"] isKindOfClass:[NSString class]] ? record[@"platform"] : @"?";
            platformCounts[platform] = @([platformCounts[platform] integerValue] + 1);
            if ([platform isEqualToString:@"qishui"]) {
                qishuiCount++;
                NSDictionary *cred = [record[@"credentials"] isKindOfClass:[NSDictionary class]] ? record[@"credentials"] : @{};
                for (id key in cred) if ([key isKindOfClass:[NSString class]]) [qishuiKeyNames addObject:key];
                NSString *rid = [record[@"id"] isKindOfClass:[NSString class]] ? record[@"id"] : @"";
                if (activeID.length && [rid isEqualToString:activeID]) activeIsQishui = YES;
            }
        }
        NSMutableArray<NSString *> *platformTexts = [NSMutableArray array];
        for (NSString *platform in [platformCounts.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
            [platformTexts addObject:[NSString stringWithFormat:@"%@:%@", platform, platformCounts[platform]]];
        }
        NSString *line = [NSString stringWithFormat:@"extra 记录 %lu 条 [%@]，汽水 %lu 条，激活为汽水=%d",
                          (unsigned long)records.count,
                          [platformTexts componentsJoinedByString:@", "],
                          (unsigned long)qishuiCount, activeIsQishui ? 1 : 0];
        [summary addObject:line];
        AQTLog(@"[cred] %@", line);
        if (qishuiCount > 0) {
            NSString *keysLine = [NSString stringWithFormat:@"汽水凭证 key：[%@]",
                                  [[qishuiKeyNames.allObjects sortedArrayUsingSelector:@selector(compare:)] componentsJoinedByString:@", "]];
            [summary addObject:keysLine];
            AQTLog(@"[cred] %@", keysLine);
        }
    } else {
        NSString *line = [NSString stringWithFormat:@"读 saved-extra-accounts.v1 失败 status=%d", (int)status];
        [summary addObject:line];
        AQTLog(@"[cred] %@", line);
    }
    OSStatus sessionStatus = noErr;
    id sessionObj = AQTKeychainJSONObject(AQTKeychainServiceMusic, AQTQishuiSessionKey, &sessionStatus);
    BOOL sessionUsable = AQTQishuiCredsUsable(AQTNormalizedCredentialMap(sessionObj));
    BOOL defaultsUsable = AQTQishuiCredsUsable(AQTNormalizedCredentialMap([defaults objectForKey:AQTQishuiSessionKey]));
    NSString *fallbackLine = [NSString stringWithFormat:@"兜底 qishui.session.v1：Keychain=%d(%d)，UserDefaults=%d",
                              sessionUsable ? 1 : 0, (int)sessionStatus, defaultsUsable ? 1 : 0];
    [summary addObject:fallbackLine];
    AQTLog(@"[cred] %@", fallbackLine);
    self.credentialSummary = summary;
}

#pragma mark - 播放监听与段会计

- (void)accumulateListening {
    if (self.anchorTime > 0) {
        self.accumulatedSeconds += MAX(0, CACurrentMediaTime() - self.anchorTime);
        self.anchorTime = self.playing ? CACurrentMediaTime() : 0;
    }
}

- (void)pollNowPlaying {
    if (!NSThread.isMainThread) {
        __weak typeof(self) weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{ [weakSelf pollNowPlaying]; });
        return;
    }
    NSDictionary *info = MPNowPlayingInfoCenter.defaultCenter.nowPlayingInfo;
    [self processNowPlayingInfo:info];
}

- (void)processNowPlayingInfo:(NSDictionary *)info {
    if (!NSThread.isMainThread) {
        __weak typeof(self) weakSelf = self;
        NSDictionary *copy = [info copy];
        dispatch_async(dispatch_get_main_queue(), ^{ [weakSelf processNowPlayingInfo:copy]; });
        return;
    }
    NSString *rawTitle = [info[MPMediaItemPropertyTitle] isKindOfClass:[NSString class]]
        ? info[MPMediaItemPropertyTitle] : nil;
    NSString *rawArtist = [info[MPMediaItemPropertyArtist] isKindOfClass:[NSString class]]
        ? info[MPMediaItemPropertyArtist] : @"";
    if (!rawTitle.length && !rawArtist.length) {
        if (self.playing) {
            self.playing = NO;
            [self accumulateListening];
            AQTLog(@"[np] nowPlaying 清空/无曲目，按暂停结算");
            [self settleQishuiSegmentFinal:NO completed:NO];
        }
        return;
    }
    // 解析 Antunes 的 nowPlaying 形态（歌词模式下 Title 是歌词、Artist 是「歌名 — 歌手」）。
    NSString *title = nil;
    NSString *artist = nil;
    AQTSplitAntunesNowPlaying(rawTitle, rawArtist, &title, &artist);
    if (!title.length) title = rawTitle ?: @"";
    if (!artist.length) artist = @"";
    if (!title.length) title = @"（未知歌曲）";
    NSNumber *durationNum = [info[MPMediaItemPropertyPlaybackDuration] isKindOfClass:[NSNumber class]]
        ? info[MPMediaItemPropertyPlaybackDuration] : nil;
    NSNumber *elapsedNum = [info[MPNowPlayingInfoPropertyElapsedPlaybackTime] isKindOfClass:[NSNumber class]]
        ? info[MPNowPlayingInfoPropertyElapsedPlaybackTime] : nil;
    NSNumber *rateNum = [info[MPNowPlayingInfoPropertyPlaybackRate] isKindOfClass:[NSNumber class]]
        ? info[MPNowPlayingInfoPropertyPlaybackRate] : nil;
    NSTimeInterval duration = durationNum ? durationNum.doubleValue : 0;
    if (!isfinite(duration) || duration < 0) duration = 0;
    NSTimeInterval elapsed = elapsedNum ? elapsedNum.doubleValue : 0;
    if (!isfinite(elapsed) || elapsed < 0) elapsed = 0;
    BOOL playing = rateNum ? (rateNum.doubleValue > 0.001) : self.playing;
    NSString *identity = [NSString stringWithFormat:@"%@\n%@", title, artist ?: @""];
    BOOL changed = ![identity isEqualToString:self.identityKey ?: @""];

    if (changed && self.identityKey.length) {
        // 切歌先结算上一曲（实际收听接近全长按 finished，否则 next）。
        [self accumulateListening];
        NSTimeInterval heard = self.accumulatedSeconds;
        BOOL completed = self.duration > 0 && heard >= self.duration - 2.0;
        AQTLog(@"[state] 切歌 上一曲 %@ — %@ 累计=%.0fs/%.0fs %@",
               self.trackTitle ?: @"?", self.trackArtist ?: @"",
               heard, self.duration, completed ? @"finished" : @"next");
        [self settleQishuiSegmentFinal:YES completed:completed];
    }
    if (changed) {
        self.identityKey = identity;
        self.trackTitle = title;
        self.trackArtist = artist ?: @"";
        self.duration = duration;
        self.stateElapsed = elapsed;
        self.accumulatedSeconds = 0;
        self.reportedSeconds = 0;
        self.startReported = NO;
        self.progressReported = NO;
        self.finishReported = NO;
        self.sessionClosed = NO;
        self.qishuiTrackID = nil;
        self.playing = playing;
        self.anchorTime = playing ? CACurrentMediaTime() : 0;
        self.trackGeneration += 1;
        AQTLog(@"[state] 新曲 %@ — %@ 时长=%.0fs 进度=%.0fs 状态=%@",
               title, artist ?: @"", duration, elapsed, playing ? @"播放" : @"暂停");
        [self resolveQishuiTrackForCurrentSong];
        [self maybeReportStart];
        [self maybeReportProgress];
        return;
    }

    self.stateElapsed = elapsed;
    if (duration > 0) self.duration = duration;
    if (playing != self.playing) {
        if (!playing) {
            self.playing = NO;
            [self accumulateListening];
            AQTLog(@"[np] 暂停 %@ — %@ 进度=%.0f 累计=%.0fs",
                   title, artist ?: @"", elapsed, self.accumulatedSeconds);
            // 暂停结算增量段（会话保持打开，续播继续累计）。
            [self settleQishuiSegmentFinal:NO completed:NO];
        } else {
            self.playing = YES;
            self.anchorTime = CACurrentMediaTime();
            AQTLog(@"[np] 播放 %@ — %@ 时长=%.0f 进度=%.0f",
                   title, artist ?: @"", duration, elapsed);
            [self maybeReportStart];
            [self maybeReportProgress];
        }
    }
    // 单曲循环重播：同一身份，已听满曲长且进度回落到前半 → 终局结算并开新会话。
    if (playing && self.duration > 0 && self.accumulatedSeconds >= self.duration - 2.0
        && elapsed < self.duration * 0.5 && !self.sessionClosed) {
        AQTLog(@"[state] 单曲循环重播 %@", title);
        [self settleQishuiSegmentFinal:YES completed:YES];
        self.accumulatedSeconds = 0;
        self.reportedSeconds = 0;
        self.startReported = NO;
        self.progressReported = NO;
        self.finishReported = NO;
        self.sessionClosed = NO;
        self.anchorTime = CACurrentMediaTime();
        [self maybeReportStart];
        [self maybeReportProgress];
        return;
    }
    if (self.playing && !self.sessionClosed) {
        [self maybeReportStart];
        [self maybeReportProgress];
    }
}

#pragma mark - 曲目匹配（歌名+歌手 → 汽水 track_id，本地缓存）

- (void)loadSearchCacheIfNeeded {
    if (self.searchCacheLoaded) return;
    self.searchCacheLoaded = YES;
    self.searchCache = [NSMutableDictionary dictionary];
    NSData *data = [NSData dataWithContentsOfFile:AQTSearchCachePath()];
    if (!data.length) return;
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![parsed isKindOfClass:[NSDictionary class]]) return;
    for (id key in (NSDictionary *)parsed) {
        id value = ((NSDictionary *)parsed)[key];
        if (![key isKindOfClass:[NSString class]] || ![value isKindOfClass:[NSDictionary class]]) continue;
        NSString *trackID = AQTStringValue(((NSDictionary *)value)[@"trackID"]);
        NSNumber *at = [((NSDictionary *)value)[@"at"] isKindOfClass:[NSNumber class]]
            ? ((NSDictionary *)value)[@"at"] : nil;
        if (trackID.length && at) self.searchCache[key] = @{@"trackID": trackID, @"at": at};
    }
}

- (void)saveSearchCache {
    if (!self.searchCacheLoaded) return;
    NSData *data = [NSJSONSerialization dataWithJSONObject:self.searchCache options:0 error:nil];
    [data writeToFile:AQTSearchCachePath() atomically:YES];
}

// 返回 trackID、"-"（无匹配负缓存）或 nil（无缓存/已过期）。只应在主线程调用。
- (NSString *)cachedTrackIDForKey:(NSString *)key {
    [self loadSearchCacheIfNeeded];
    NSDictionary *entry = self.searchCache[key];
    if (![entry isKindOfClass:[NSDictionary class]]) return nil;
    NSString *trackID = AQTStringValue(entry[@"trackID"]);
    if (!trackID.length) return nil;
    NSTimeInterval at = [entry[@"at"] doubleValue];
    NSTimeInterval maxAge = [trackID isEqualToString:@"-"] ? 12 * 3600 : 90 * 24 * 3600;
    if (NSDate.date.timeIntervalSince1970 - at > maxAge) return nil;
    return trackID;
}

- (void)storeTrackID:(NSString *)trackID forKey:(NSString *)key {
    if (!key.length) return;
    [self loadSearchCacheIfNeeded];
    self.searchCache[key] = @{@"trackID": trackID.length ? trackID : @"-",
                              @"at": @(NSDate.date.timeIntervalSince1970)};
    if (self.searchCache.count > 1500) {
        NSArray<NSString *> *sorted = [self.searchCache.allKeys sortedArrayUsingComparator:^NSComparisonResult(NSString *a, NSString *b) {
            double ta = [self.searchCache[a][@"at"] doubleValue];
            double tb = [self.searchCache[b][@"at"] doubleValue];
            if (ta < tb) return NSOrderedAscending;
            if (ta > tb) return NSOrderedDescending;
            return NSOrderedSame;
        }];
        NSUInteger removeCount = self.searchCache.count - 1000;
        for (NSUInteger i = 0; i < removeCount && i < sorted.count; i++) {
            [self.searchCache removeObjectForKey:sorted[i]];
        }
    }
    [self saveSearchCache];
}

- (void)resolveQishuiTrackForCurrentSong {
    NSString *title = self.trackTitle ?: @"";
    NSString *artist = self.trackArtist ?: @"";
    NSTimeInterval duration = self.duration;
    if (!title.length) return;
    NSString *key = AQTSearchCacheKey(title, artist);
    NSString *cached = [self cachedTrackIDForKey:key];
    if (cached.length) {
        if ([cached isEqualToString:@"-"]) {
            AQTLog(@"[qishui] 本地缓存标记无匹配（稍后重试） 歌名=%@", title);
            return;
        }
        self.qishuiTrackID = cached;
        AQTLog(@"[qishui] 命中本地缓存 trackID=%@ 歌名=%@", cached, title);
        [self maybeReportStart];
        [self maybeReportProgress];
        return;
    }
    NSUInteger generation = self.trackGeneration;
    dispatch_async(AQTQishuiQueue(), ^{
        NSString *found = [self searchQishuiTrackForTitle:title artist:artist duration:duration];
        dispatch_async(dispatch_get_main_queue(), ^{
            if (found == nil) return; // 网络/取签失败不写缓存，下次再试
            [self storeTrackID:found forKey:key];
            if (generation != self.trackGeneration) return; // 已切歌，仅写缓存
            if (found.length) {
                self.qishuiTrackID = found;
                [self maybeReportStart];
                [self maybeReportProgress];
            }
        });
    });
}

// 在汽水串行队列同步执行；返回 trackID、@""（搜索成功但无匹配）或 nil（失败，不缓存）。
- (NSString *)searchQishuiTrackForTitle:(NSString *)title artist:(NSString *)artist duration:(NSTimeInterval)duration {
    NSDictionary<NSString *, NSString *> *credentials = [self currentQishuiCredentials];
    if (!credentials) {
        AQTLog(@"[qishui] 搜索跳过：汽水凭证不可用（未登录）");
        return nil;
    }
    NSString *deviceID = [self qishuiDeviceID];
    NSString *firstArtist = AQTFirstArtist(artist);
    NSMutableArray<NSString *> *keywords = [NSMutableArray array];
    if (firstArtist.length) [keywords addObject:[NSString stringWithFormat:@"%@ %@", title, firstArtist]];
    [keywords addObject:title];
    static BOOL searchSignerRejected = NO; // 只在汽水串行队列访问
    NSUInteger lastCandidateCount = 0;
    NSInteger lastStatus = 0;
    for (NSString *keyword in keywords) {
        NSString *url = [NSString stringWithFormat:
            @"https://api.qishui.com/luna/pc/search/track?%@&q=%@&cursor=0&count=20",
            [self qishuiCommonQueryWithDeviceID:deviceID], AQTQueryEncoded(keyword)];
        NSURL *requestURL = [NSURL URLWithString:url];
        if (!requestURL) continue;
        NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:requestURL
            cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:20];
        request.HTTPMethod = @"GET";
        [request setValue:@"LunaPC/4.0.0(604844871)" forHTTPHeaderField:@"User-Agent"];
        [request setValue:@"foreground" forHTTPHeaderField:@"x-luna-background-type"];
        [request setValue:@"0" forHTTPHeaderField:@"x-luna-is-background-req"];
        [request setValue:@"1" forHTTPHeaderField:@"x-luna-is-local-user"];
        [request setValue:@"application/json" forHTTPHeaderField:@"Accept"];
        NSString *cookieHeader = [self qishuiCookieHeaderWithCredentials:credentials];
        if (cookieHeader.length) [request setValue:cookieHeader forHTTPHeaderField:@"Cookie"];
        BOOL signedOK = NO;
        if (!searchSignerRejected) {
            // 主签名机只签 song-tab/action/mcheck；搜索先试一次，被拒后本进程不再重试，
            // 改为走 Antunes 内置公开签名协议（其本身就是这样给搜索签名的）。
            signedOK = [self qishuiApplySignatureToRequest:request bodyData:nil
                                             allowRefresh:NO retried:NO logFailure:NO];
            if (!signedOK) {
                searchSignerRejected = YES;
                AQTLog(@"[qishui] 签名机不签搜索路径，搜索改用内置签名");
            }
        }
        if (!signedOK) signedOK = [self aqt_applySodaMSignatureToRequest:request];
        if (!signedOK) {
            AQTLog(@"[qishui] 搜索取签失败（签名机与内置签名均不可用）");
            return nil;
        }
        NSDictionary *response = [self qishuiHTTP:request];
        NSInteger status = [response[@"status"] integerValue];
        lastStatus = status;
        NSData *data = response[@"data"];
        if (response[@"error"] || status < 200 || status >= 300 || !data.length) {
            AQTLog(@"[qishui] 搜索请求失败 HTTP %ld%@", (long)status,
                   response[@"error"] ? [NSString stringWithFormat:@" err=%@", response[@"error"]] : @"");
            return nil;
        }
        id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
        NSArray<NSDictionary *> *candidates = AQTSearchCandidatesFromResponse(parsed);
        lastCandidateCount = candidates.count;
        NSString *matched = AQTPickBestCandidate(candidates, title, artist, duration);
        if (matched.length) {
            AQTLog(@"[qishui] 搜索匹配 \"%@\" — \"%@\" -> trackID=%@（候选 %lu）",
                   title, artist ?: @"", matched, (unsigned long)candidates.count);
            return matched;
        }
    }
    AQTLog(@"[qishui] 搜索无匹配 \"%@\" — \"%@\" HTTP %ld 候选=%lu",
           title, artist ?: @"", (long)lastStatus, (unsigned long)lastCandidateCount);
    return @"";
}

#pragma mark - 开播 / 进度 / 结算

- (void)maybeReportStart {
    if (!self.playing || self.sessionClosed) return;
    if (!AQTQishuiSyncEnabled()) return;
    if (!self.qishuiTrackID.length) return;
    if (!self.startReported) {
        self.startReported = YES;
        [self enqueueQishuiSegment:@{
            @"kind": @"start", @"trackID": self.qishuiTrackID,
            @"duration": @(MAX(0, (NSInteger)llround(self.duration))),
        }];
        AQTLog(@"[qishui] 开播入队 trackID=%@", self.qishuiTrackID);
    }
    [self flushQishuiPendingSegments];
}

- (void)maybeReportProgress {
    if (!self.playing || self.sessionClosed) return;
    if (!AQTQishuiSyncEnabled() || !self.qishuiTrackID.length) return;
    if (!self.startReported || self.progressReported) return;
    if (self.stateElapsed > 0.5) {
        self.progressReported = YES;
        [self enqueueQishuiSegment:@{
            @"kind": @"progress", @"trackID": self.qishuiTrackID,
            @"progress": @(self.stateElapsed),
            @"duration": @(MAX(0, (NSInteger)llround(self.duration))),
        }];
        [self flushQishuiPendingSegments];
    }
}

- (NSInteger)qishuiDailyReportedSeconds {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    if (![[defaults stringForKey:@"aqt.qishuiDailyDate"] isEqualToString:[self dailyDateKey]]) return 0;
    return [defaults integerForKey:@"aqt.qishuiDailySeconds"];
}

- (void)addQishuiDailyReportedSeconds:(NSInteger)seconds {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    [defaults setObject:[self dailyDateKey] forKey:@"aqt.qishuiDailyDate"];
    [defaults setInteger:[self qishuiDailyReportedSeconds] + seconds
                  forKey:@"aqt.qishuiDailySeconds"];
}

- (NSString *)dailyDateKey {
    NSDateFormatter *formatter = [[NSDateFormatter alloc] init];
    formatter.dateFormat = @"yyyy-M-d";
    formatter.timeZone = [NSTimeZone timeZoneWithName:@"Asia/Shanghai"];
    formatter.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
    return [formatter stringFromDate:[NSDate date]];
}

- (void)settleQishuiSegmentFinal:(BOOL)final completed:(BOOL)completed {
    if (!AQTQishuiSyncEnabled()) { // 关同步：不结算不上报，已入队待补保留
        if (final) self.sessionClosed = YES;
        return;
    }
    if (!self.qishuiTrackID.length) {
        if (final) self.sessionClosed = YES;
        return;
    }
    NSInteger cap = self.duration > 0 ? (NSInteger)llround(self.duration) : NSIntegerMax;
    NSInteger cappedPlayed = MIN((NSInteger)self.accumulatedSeconds, cap);
    NSInteger segment = cappedPlayed - self.reportedSeconds;
    NSInteger minimum = completed ? 1 : 5;
    // pause 已把整首报满时 segment=0，切歌 final 仍要补发 audio_finish / player_metrics(finish)（每曲只补一次）。
    BOOL finishCatchUp = final && !self.finishReported && cappedPlayed >= (completed ? 1 : 5);
    if ((segment < minimum && !finishCatchUp) || cappedPlayed >= 3 * 3600) {
        if (final) self.sessionClosed = YES;
        return;
    }
    NSInteger allowance = 24 * 3600 - [self qishuiDailyReportedSeconds];
    if (allowance <= 0 && !finishCatchUp) {
        AQTLog(@"[qishui] 今日上报已达 24 小时上限，跳过本段 trackID=%@ segment=%ld",
               self.qishuiTrackID, (long)segment);
        self.reportedSeconds += segment;
        if (final) self.sessionClosed = YES;
        return;
    }
    NSInteger reportSegment = MAX(0, MIN(segment, allowance));
    NSInteger cumulative = self.reportedSeconds + segment; // 整曲实际累计（= cappedPlayed）
    NSInteger cumulativeOut = MAX(cumulative, self.reportedSeconds + reportSegment);
    [self enqueueQishuiSegment:@{
        @"kind": @"duration",
        @"trackID": self.qishuiTrackID,
        @"seconds": @(reportSegment),
        @"cumulativeSeconds": @(cumulativeOut),
        @"duration": @(MAX(0, (NSInteger)llround(self.duration))),
        @"final": @(final),
        @"completed": @(completed),
    }];
    AQTLog(@"[qishui] 结算入队 trackID=%@ 本段=%lds 累计=%lds 曲长=%.0fs %@%@ 待补 %lu 段",
           self.qishuiTrackID, (long)reportSegment, (long)cumulativeOut,
           self.duration, completed ? @"finished" : (final ? @"next" : @"pause"),
           (finishCatchUp && segment <= 0) ? @" finish补发" : @"",
           (unsigned long)[self qishuiPendingSegments].count);
    self.reportedSeconds += segment;
    if (final) {
        self.finishReported = YES;
        self.sessionClosed = YES;
    }
    [self flushQishuiPendingSegments];
}

#pragma mark - 汽水待补队列（落盘）

- (NSString *)qishuiPendingPath {
    return [AQTDirectory() stringByAppendingPathComponent:@"pending-qishui.json"];
}

- (NSMutableArray<NSDictionary *> *)qishuiPendingSegments {
    NSData *data = [NSData dataWithContentsOfFile:[self qishuiPendingPath]];
    if (!data.length) return [NSMutableArray array];
    id parsed = [NSJSONSerialization JSONObjectWithData:data options:0 error:nil];
    if (![parsed isKindOfClass:[NSArray class]]) return [NSMutableArray array];
    NSMutableArray<NSDictionary *> *segments = [NSMutableArray array];
    for (id entry in (NSArray *)parsed) {
        if ([entry isKindOfClass:[NSDictionary class]]) [segments addObject:entry];
    }
    return segments;
}

- (void)saveQishuiPendingSegments:(NSArray<NSDictionary *> *)segments {
    NSData *data = [NSJSONSerialization dataWithJSONObject:segments options:0 error:nil];
    [data writeToFile:[self qishuiPendingPath] atomically:YES];
}

// 待补文件读-改-写必须串行：结算/开播在主线程入队、补发在汽水队列改 attempted，
// 两边无锁并发会把 attempted 覆盖回 NO 致同段重复发送。所有 RMW 进同一把锁，发送在锁外。
static NSLock *AQTQishuiPendingLock(void) {
    static NSLock *lock;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ lock = [[NSLock alloc] init]; });
    return lock;
}

- (void)enqueueQishuiSegment:(NSDictionary *)segment {
    NSMutableDictionary *pending = [segment mutableCopy];
    pending[@"id"] = NSUUID.UUID.UUIDString;
    pending[@"queuedAt"] = @((long long)NSDate.date.timeIntervalSince1970);
    pending[@"attemptCount"] = @0;
    pending[@"nextAttemptAt"] = @0;
    pending[@"attempted"] = @NO;
    [AQTQishuiPendingLock() lock];
    NSMutableArray<NSDictionary *> *segments = [self qishuiPendingSegments];
    [segments addObject:pending];
    if (segments.count > 100) {
        [segments removeObjectsInRange:NSMakeRange(0, segments.count - 100)];
    }
    [self saveQishuiPendingSegments:segments];
    [AQTQishuiPendingLock() unlock];
}

// 串行补发（专用队列同步跑发送链）：每轮最多尝试到期前 3 段；
// 发送前失败阶梯退避——首次 10s、再失败 30s、之后 60s 起翻倍封顶 30min；
// 退避到期自动再调一轮补发（不用等下一条播放事件）。
- (void)flushQishuiPendingSegments {
    if (!AQTQishuiSyncEnabled()) return; // 关同步暂停补发，待补保留
    if (!NSThread.isMainThread) {
        __weak typeof(self) weakSelf = self;
        dispatch_async(dispatch_get_main_queue(), ^{ [weakSelf flushQishuiPendingSegments]; });
        return;
    }
    if (self.flushingQishuiPending) return;
    self.flushingQishuiPending = YES;
    dispatch_async(AQTQishuiQueue(), ^{
        [AQTQishuiPendingLock() lock];
        NSMutableArray<NSDictionary *> *segments = [self qishuiPendingSegments];
        long long now = (long long)NSDate.date.timeIntervalSince1970;
        NSMutableArray<NSDictionary *> *kept = [NSMutableArray array];
        for (NSDictionary *segment in segments) {
            if ([segment[@"attempted"] boolValue]) continue; // 发送中死亡，丢弃
            if (now - [segment[@"queuedAt"] longLongValue] > 7 * 24 * 3600) continue;
            [kept addObject:segment];
        }
        if (kept.count != segments.count) [self saveQishuiPendingSegments:kept];
        [AQTQishuiPendingLock() unlock];
        NSInteger tried = 0;
        NSInteger retryDelay = 0;
        while (tried < 3) {
            if (!AQTQishuiSyncEnabled()) break;
            now = (long long)NSDate.date.timeIntervalSince1970;
            [AQTQishuiPendingLock() lock];
            segments = [self qishuiPendingSegments];
            NSInteger index = -1;
            for (NSInteger i = 0; i < (NSInteger)segments.count; i++) {
                if (![segments[i][@"attempted"] boolValue]
                    && [segments[i][@"nextAttemptAt"] longLongValue] <= now) { index = i; break; }
            }
            if (index < 0) { [AQTQishuiPendingLock() unlock]; break; }
            NSMutableDictionary *segment = [segments[index] mutableCopy];
            if (!segment[@"id"]) segment[@"id"] = NSUUID.UUID.UUIDString;
            segment[@"attempted"] = @YES;
            segments[index] = segment;
            [self saveQishuiPendingSegments:segments]; // 先落盘后发送
            [AQTQishuiPendingLock() unlock];
            tried++;
            NSDictionary *result = [self sendQishuiSegment:segment];
            NSInteger outcome = [result[@"outcome"] integerValue];
            NSString *reason = result[@"reason"] ?: @"";
            [AQTQishuiPendingLock() lock];
            segments = [self qishuiPendingSegments];
            NSInteger found = -1;
            for (NSInteger i = 0; i < (NSInteger)segments.count; i++) {
                NSDictionary *candidate = segments[i];
                if ([candidate[@"id"] isEqual:segment[@"id"]]) { found = i; break; }
            }
            if (outcome == 1) { // 发送前失败：退避留队
                NSInteger attempts = [segment[@"attemptCount"] integerValue] + 1;
                NSInteger delay = attempts <= 1 ? 10
                    : (attempts == 2 ? 30 : MIN(60 * (1 << MIN(attempts - 3, 5)), 1800));
                segment[@"attempted"] = @NO;
                segment[@"attemptCount"] = @(attempts);
                segment[@"nextAttemptAt"] = @(now + delay);
                segment[@"queuedAt"] = @(now);
                if (found >= 0) segments[found] = segment;
                [self saveQishuiPendingSegments:segments];
                [AQTQishuiPendingLock() unlock];
                retryDelay = delay;
                AQTLog(@"[qishui] 发送前失败留队 kind=%@ trackID=%@ 原因=%@ 待补剩 %lu，%lds 后重试",
                       segment[@"kind"], segment[@"trackID"], reason,
                       (unsigned long)segments.count, (long)delay);
                self.lastQishuiResult = [NSString stringWithFormat:@"待补：%@", reason];
                break;
            }
            if (found >= 0) [segments removeObjectAtIndex:found];
            [self saveQishuiPendingSegments:segments];
            [AQTQishuiPendingLock() unlock];
            if (outcome == 0) {
                if ([segment[@"kind"] isEqualToString:@"duration"]
                    && [segment[@"seconds"] integerValue] > 0) {
                    [self addQishuiDailyReportedSeconds:[segment[@"seconds"] integerValue]];
                    [self recordStatsPlatform:@"qishui" seconds:[segment[@"seconds"] integerValue]
                                     trackKey:segment[@"trackID"]];
                }
                AQTLog(@"[qishui] 已发送 kind=%@ trackID=%@%@ 待补剩 %lu",
                       segment[@"kind"], segment[@"trackID"],
                       [segment[@"kind"] isEqualToString:@"duration"]
                           ? [NSString stringWithFormat:@" seconds=%@", segment[@"seconds"]] : @"",
                       (unsigned long)segments.count);
                self.lastQishuiResult = [segment[@"kind"] isEqualToString:@"duration"]
                    ? [NSString stringWithFormat:@"已发送 %@s", segment[@"seconds"]]
                    : @"已发送";
            } else {
                AQTLog(@"[qishui] 失败丢弃 kind=%@ trackID=%@ 原因=%@ 待补剩 %lu",
                       segment[@"kind"], segment[@"trackID"], reason,
                       (unsigned long)segments.count);
                self.lastQishuiResult = [NSString stringWithFormat:@"失败：%@", reason];
            }
        }
        dispatch_async(dispatch_get_main_queue(), ^{
            self.flushingQishuiPending = NO;
            if (retryDelay > 0) {
                __weak typeof(self) weakSelf = self;
                dispatch_after(dispatch_time(DISPATCH_TIME_NOW,
                    (int64_t)(retryDelay * NSEC_PER_SEC)),
                    dispatch_get_main_queue(), ^{
                        [weakSelf flushQishuiPendingSegments];
                });
            }
        });
    });
}

#pragma mark - 汽水请求参数（同步跑在汽水串行队列）

- (NSString *)qishuiDeviceID {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    if (![[defaults stringForKey:@"aqt.qishuiDeviceID"] isEqualToString:AQTQishuiFixedDeviceID])
        [defaults setObject:AQTQishuiFixedDeviceID forKey:@"aqt.qishuiDeviceID"];
    return AQTQishuiFixedDeviceID;
}

- (NSString *)qishuiInstallID {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    if (![[defaults stringForKey:@"aqt.qishuiInstallID"] isEqualToString:AQTQishuiFixedInstallID])
        [defaults setObject:AQTQishuiFixedInstallID forKey:@"aqt.qishuiInstallID"];
    return AQTQishuiFixedInstallID;
}

- (NSString *)qishuiSessionID {
    static NSString *sessionID = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ sessionID = NSUUID.UUID.UUIDString; });
    return sessionID;
}

- (NSTimeInterval)qishuiLaunchUptime {
    static NSTimeInterval launch = 0;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ launch = NSProcessInfo.processInfo.systemUptime; });
    return launch;
}

- (double)qishuiLaunchDurationMS {
    double elapsed = NSProcessInfo.processInfo.systemUptime - [self qishuiLaunchUptime];
    return MAX(elapsed, 0) * 1000.0 + 1000.0;
}

- (NSInteger)qishuiNextReportCount {
    static NSInteger count = 0;
    @synchronized (self) { return ++count; }
}

- (NSDictionary *)qishuiApplogEvent:(NSString *)event params:(NSDictionary *)params {
    NSMutableDictionary *full = [params mutableCopy];
    if (!full[@"report_count"])
        full[@"report_count"] = @([self qishuiNextReportCount]);
    if (!full[@"duration_from_launch"])
        full[@"duration_from_launch"] = @([self qishuiLaunchDurationMS]);
    NSData *json = [NSJSONSerialization dataWithJSONObject:full options:0 error:nil];
    return @{
        @"event": event,
        @"params": json ? [[NSString alloc] initWithData:json encoding:NSUTF8StringEncoding] : @"{}",
        @"time": @((long long)NSDate.date.timeIntervalSince1970),
    };
}

- (NSDictionary *)qishuiMediaParams:(NSString *)trackID {
    return @{
        @"group_type": @"track", @"group_id": trackID ?: @"",
        @"media_type": @"track", @"scene_name": @"track_reco",
        @"page": @"track_reco", @"queue_type": @"daily_mix",
        @"is_red_collected": @0, @"media_start_play_mode": @"loop",
        @"play_action_type": @"next", @"risk_result": @0,
        @"is_preview": @0, @"track_quality": @"highest",
        @"user_selected_quality": @"highest",
    };
}

// 一段对应的 applog 事件组（字段对照 libresoda report.rs，与 CodaDurationTweak v0.6.15 一致）。
- (NSArray<NSDictionary *> *)qishuiEventsForSegment:(NSDictionary *)segment {
    NSString *kind = segment[@"kind"];
    NSString *trackID = segment[@"trackID"];
    NSTimeInterval duration = [segment[@"duration"] doubleValue];
    if ([kind isEqualToString:@"start"]) {
        return @[[self qishuiApplogEvent:@"audio_play"
                                  params:[self qishuiMediaParams:trackID]]];
    }
    if ([kind isEqualToString:@"progress"]) {
        NSMutableDictionary *params = [[self qishuiMediaParams:trackID] mutableCopy];
        params[@"type"] = @"progressed";
        params[@"engine_version"] = @"v4";
        params[@"enable_disk_cache"] = @1;
        params[@"enable_player_precreate"] = @1;
        params[@"session_id"] = [self qishuiSessionID];
        params[@"extra_data"] = [NSString stringWithFormat:@"%@", segment[@"progress"] ?: @0];
        params[@"duration"] = @(MAX(0, duration));
        return @[[self qishuiApplogEvent:@"player_metrics" params:params]];
    }
    // duration：暂停只发 audio_over；切歌/播完补 audio_finish + finish 指标。
    NSInteger seconds = [segment[@"seconds"] integerValue];
    NSInteger cumulative = [segment[@"cumulativeSeconds"] integerValue];
    BOOL final = [segment[@"final"] boolValue];
    BOOL completed = [segment[@"completed"] boolValue];
    NSString *status = completed ? @"finished" : (final ? @"next" : @"pause");
    long long segmentMS = MAX(0, seconds) * 1000LL;
    long long cumulativeSeconds = cumulative > seconds ? cumulative : MAX(0, seconds);
    long long playedMS = cumulativeSeconds * 1000LL;
    double totalMS = MAX(duration * 1000.0, 1.0);
    double pct = MIN(MAX(playedMS / totalMS, 0.0), 1.0);
    NSMutableDictionary *over = [[self qishuiMediaParams:trackID] mutableCopy];
    over[@"duration"] = @(playedMS);
    over[@"duration_pct"] = @(pct);
    over[@"audio_over_status"] = status;
    NSMutableArray<NSDictionary *> *events = [NSMutableArray arrayWithObject:
        [self qishuiApplogEvent:@"audio_over" params:over]];
    if (final) {
        NSMutableDictionary *finish = [[self qishuiMediaParams:trackID] mutableCopy];
        finish[@"duration"] = @(playedMS);
        finish[@"duration_pct"] = @(pct);
        finish[@"audio_finish_status"] = status;
        finish[@"foreground_dur"] = @(playedMS);
        finish[@"background_dur"] = @0;
        finish[@"is_lyrics_move"] = @0;
        finish[@"is_progress_bar_move"] = @0;
        [events addObject:[self qishuiApplogEvent:@"audio_finish" params:finish]];
        NSMutableDictionary *metric = [[self qishuiMediaParams:trackID] mutableCopy];
        metric[@"type"] = @"finish";
        metric[@"engine_version"] = @"v4";
        metric[@"enable_disk_cache"] = @1;
        metric[@"enable_player_precreate"] = @1;
        metric[@"session_id"] = [self qishuiSessionID];
        metric[@"cost"] = @(playedMS);
        metric[@"duration"] = @(MAX(0, duration));
        metric[@"extra_data"] = @"";
        [events addObject:[self qishuiApplogEvent:@"player_metrics" params:metric]];
    }
    // duration 段尾随 usage_statistics tick（增量 0 的 finish 补发不发）。
    if (seconds > 0) {
        long long nowMS = (long long)(NSDate.date.timeIntervalSince1970 * 1000);
        [events addObject:[self qishuiApplogEvent:@"usage_statistics" params:@{
            @"type": @"tick",
            @"datetime": [NSString stringWithFormat:@"%lld", nowMS],
            @"foreground_duration": @(segmentMS),
            @"background_duration": @0,
            @"duration": @(segmentMS),
        }]];
    }
    return events;
}

// 同步 HTTP（汽水队列/签名拉取内）：返回 @{status, data?, error?}，error 只带错误码不带凭证。
- (NSDictionary *)qishuiHTTP:(NSMutableURLRequest *)request {
    return [self qishuiHTTP:request timeout:20];
}

- (NSDictionary *)qishuiHTTP:(NSMutableURLRequest *)request timeout:(NSTimeInterval)timeout {
    request.HTTPShouldHandleCookies = NO;
    request.timeoutInterval = timeout;
    __block NSData *resultData = nil;
    __block NSInteger status = 0;
    __block NSError *resultError = nil;
    dispatch_semaphore_t semaphore = dispatch_semaphore_create(0);
    NSURLSessionConfiguration *config = NSURLSessionConfiguration.ephemeralSessionConfiguration;
    config.HTTPCookieStorage = nil;
    config.HTTPCookieAcceptPolicy = NSHTTPCookieAcceptPolicyNever;
    NSURLSession *session = [NSURLSession sessionWithConfiguration:config];
    NSURLSessionDataTask *task = [session dataTaskWithRequest:request
        completionHandler:^(NSData *data, NSURLResponse *response, NSError *error) {
            resultData = data;
            status = [(NSHTTPURLResponse *)response statusCode];
            resultError = error;
            dispatch_semaphore_signal(semaphore);
        }];
    [task resume];
    int64_t waitSeconds = (int64_t)(timeout + 5);
    dispatch_semaphore_wait(semaphore, dispatch_time(DISPATCH_TIME_NOW, waitSeconds * NSEC_PER_SEC));
    [session finishTasksAndInvalidate];
    NSMutableDictionary *result = [@{@"status": @(status)} mutableCopy];
    if (resultData) result[@"data"] = resultData;
    if (resultError) result[@"error"] = @(resultError.code);
    return result;
}

// TT 公共 query（最近播放 / feed / action / search 共用 PC 4.0.0 口径）。
- (NSString *)qishuiCommonQueryWithDeviceID:(NSString *)deviceID {
    NSDictionary<NSString *, NSString *> *common = @{
        @"aid": @"386088", @"app_name": @"luna_pc", @"region": @"cn",
        @"geo_region": @"cn", @"os_region": @"cn", @"sim_region": @"",
        @"device_id": deviceID ?: @"", @"cdid": @"", @"iid": [self qishuiInstallID],
        @"version_name": @"4.0.0", @"version_code": @"40000000",
        @"channel": @"official", @"build_mode": @"master",
        @"network_carrier": @"", @"ac": @"wifi",
        @"tz_name": NSTimeZone.localTimeZone.name ?: @"Asia/Shanghai",
        @"resolution": @"", @"device_platform": @"windows",
        @"device_type": @"Windows", @"os_version": @"Windows 11 Home China",
        @"fp": deviceID ?: @"",
    };
    NSMutableArray<NSString *> *pairs = [NSMutableArray array];
    for (NSString *key in [common.allKeys sortedArrayUsingSelector:@selector(compare:)]) {
        [pairs addObject:[NSString stringWithFormat:@"%@=%@", key,
            [common[key] stringByAddingPercentEncodingWithAllowedCharacters:
                NSCharacterSet.URLQueryAllowedCharacterSet]]];
    }
    return [pairs componentsJoinedByString:@"&"];
}

// cookie 拼法：凭证 cookie 若已是 name=value 串原样带；缺 sessionid 时用 sessionid 凭证补拼（只拼不记日志）。
- (NSString *)qishuiCookieHeaderWithCredentials:(NSDictionary<NSString *, NSString *> *)credentials {
    NSString *cookieHeader = credentials[@"cookie"] ?: @"";
    NSString *sessionID = credentials[@"sessionid"] ?: @"";
    if (sessionID.length && ![cookieHeader containsString:@"sessionid="]) {
        NSString *pair = [NSString stringWithFormat:@"sessionid=%@", sessionID];
        cookieHeader = cookieHeader.length
            ? [NSString stringWithFormat:@"%@; %@", cookieHeader, pair] : pair;
    }
    if (cookieHeader.length && ![cookieHeader containsString:@"="]) {
        cookieHeader = [NSString stringWithFormat:@"sessionid=%@", cookieHeader];
    }
    return cookieHeader;
}

// 内置默认 token（分段拼接防随手 grep；公开仓/公开 dylib 里等于公开，
// 只作签名机低权限门票：签名机只签 song-tab/action/mcheck + 限流，拿不到 Cookie/账号）。
static NSString *AQTBuiltInSignerToken(void) {
    return [NSString stringWithFormat:@"%@%@%@",
        @"12a43d3b4a940156", @"2721cf3070447090", @"2954805fdf0cda29"];
}

// 登录汽水 + 汽水开关开时自动填 token（面板/取签共用）：配置拉不到时用内置默认填入存本机。
- (BOOL)qishuiFillBuiltInTokenIfNeeded {
    if (!AQTQishuiSyncEnabled() || ![self qishuiLoggedIn]) return NO;
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    if ([defaults stringForKey:@"aqt.signerToken"].length) return NO;
    [defaults setObject:AQTBuiltInSignerToken() forKey:@"aqt.signerToken"];
    AQTLog(@"[qishui] 签名机 token 已自动填入");
    return YES;
}

// 拉最新签名机地址+token 并校验后填入（节流 10 分钟，force 跳过）。
// 先取 main 最新 commit SHA（Accept: sha，no-cache，12s 超时，校验 40 位十六进制），
// 把不可变 SHA 路径的 raw / ghfast 源排最前，绕开 main 分支路径的 CDN 边缘缓存；取 SHA
// 失败或非法则退回原 main 多源兜底。地址校验：https、Pinggy 后缀、无 user/pass/端口/路径、
// 长度上限；token 只在已登录汽水且开关开时自动填入，overwriteToken=YES 时覆盖旧 token。
- (BOOL)qishuiRefreshSignerConfigForce:(BOOL)force overwriteToken:(BOOL)overwriteToken {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSTimeInterval now = NSDate.date.timeIntervalSince1970;
    if (!force && now - [defaults doubleForKey:@"aqt.signerURLFetchedAt"] < 600)
        return [self qishuiFillBuiltInTokenIfNeeded];
    [defaults setDouble:now forKey:@"aqt.signerURLFetchedAt"];
    NSString *commitSHA = @"";
    NSURL *shaURL = [NSURL URLWithString:[NSString stringWithFormat:
        AQTSignerCommitSHAAPI, (long long)now]];
    if (shaURL) {
        NSMutableURLRequest *shaReq = [NSMutableURLRequest requestWithURL:shaURL
            cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:12];
        [shaReq setValue:@"application/vnd.github.sha" forHTTPHeaderField:@"Accept"];
        [shaReq setValue:@"no-cache" forHTTPHeaderField:@"Cache-Control"];
        [shaReq setValue:@"AntunesQishuiTweak" forHTTPHeaderField:@"User-Agent"];
        NSDictionary *shaResponse = [self qishuiHTTP:shaReq timeout:12];
        NSData *shaData = shaResponse[@"data"];
        if (!shaResponse[@"error"] && [shaResponse[@"status"] integerValue] == 200
            && shaData.length && shaData.length <= 128) {
            NSString *shaText = [[[NSString alloc] initWithData:shaData
                encoding:NSUTF8StringEncoding] ?: @""
                stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
            NSCharacterSet *shaBad = [NSCharacterSet characterSetWithCharactersInString:
                @"0123456789abcdefABCDEF"].invertedSet;
            BOOL shaOK = shaText.length == 40
                && [shaText rangeOfCharacterFromSet:shaBad].location == NSNotFound;
            if (shaOK) commitSHA = shaText.lowercaseString;
        }
    }
    NSMutableArray<NSString *> *sources = [NSMutableArray array];
    if (commitSHA.length) {
        [sources addObject:[NSString stringWithFormat:AQTSignerURLSourceRawSHA, commitSHA]];
        [sources addObject:[NSString stringWithFormat:AQTSignerURLSourceGhfastSHA, commitSHA]];
    }
    [sources addObjectsFromArray:@[
        [NSString stringWithFormat:AQTSignerURLSourceAPI, (long long)now],
        [NSString stringWithFormat:AQTSignerURLSourceRaw, (long long)now],
        [NSString stringWithFormat:AQTSignerURLSourceGhfast, (long long)now],
    ]];
    NSString *host = @"";
    NSArray<NSString *> *fields = nil;
    for (NSUInteger i = 0; i < sources.count; i++) {
        NSURL *sourceURL = [NSURL URLWithString:sources[i]];
        if (!sourceURL) continue;
        NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:sourceURL
            cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:20];
        [req setValue:@"no-cache" forHTTPHeaderField:@"Cache-Control"];
        [req setValue:@"AntunesQishuiTweak" forHTTPHeaderField:@"User-Agent"];
        if ([sourceURL.host.lowercaseString isEqualToString:@"api.github.com"]) {
            [req setValue:@"application/vnd.github.raw+json" forHTTPHeaderField:@"Accept"];
        }
        NSDictionary *response = [self qishuiHTTP:req];
        NSData *data = response[@"data"];
        if (response[@"error"] || [response[@"status"] integerValue] != 200
            || !data.length || data.length > 512)
            continue;
        NSString *text = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"";
        NSArray<NSString *> *lines = [text componentsSeparatedByCharactersInSet:
            NSCharacterSet.whitespaceAndNewlineCharacterSet];
        NSMutableArray<NSString *> *parsed = [NSMutableArray array];
        for (NSString *line in lines) if (line.length) [parsed addObject:line];
        NSString *candidate = parsed.firstObject ?: @"";
        NSURL *url = [NSURL URLWithString:candidate];
        NSString *candidateHost = url.host.lowercaseString ?: @"";
        BOOL hostOK = [candidateHost hasSuffix:@".run.pinggy-free.link"]
            || [candidateHost hasSuffix:@".pinggy.link"];
        if (![url.scheme.lowercaseString isEqualToString:@"https"] || !hostOK
            || url.user.length || url.password.length || url.port
            || (url.path.length && ![url.path isEqualToString:@"/"])) {
            continue;
        }
        host = candidateHost;
        fields = parsed;
        break;
    }
    if (!fields) {
        AQTLog(@"[qishui] 拉取签名机配置失败");
        return [self qishuiFillBuiltInTokenIfNeeded];
    }
    BOOL changed = NO;
    NSString *clean = [NSString stringWithFormat:@"https://%@", host];
    if (![clean isEqualToString:[defaults stringForKey:@"aqt.signerURL"] ?: @""]) {
        [defaults setObject:clean forKey:@"aqt.signerURL"];
        AQTLog(@"[qishui] 签名机地址已自动更新");
        changed = YES;
    }
    NSString *remoteToken = fields.count > 1 ? fields[1] : @"";
    NSCharacterSet *tokenBad = [NSCharacterSet characterSetWithCharactersInString:
        @"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-"].invertedSet;
    BOOL tokenOK = remoteToken.length >= 16 && remoteToken.length <= 128
        && [remoteToken rangeOfCharacterFromSet:tokenBad].location == NSNotFound;
    if (tokenOK && AQTQishuiSyncEnabled() && [self qishuiLoggedIn]) {
        NSString *oldToken = [defaults stringForKey:@"aqt.signerToken"] ?: @"";
        if (![remoteToken isEqualToString:oldToken]
            && (overwriteToken || !oldToken.length)) {
            [defaults setObject:remoteToken forKey:@"aqt.signerToken"];
            AQTLog(@"[qishui] 签名机 token 已自动填入");
            changed = YES;
        }
    }
    if ([self qishuiFillBuiltInTokenIfNeeded]) changed = YES;
    return changed;
}

// 面板/开关触发：后台拉配置自动填地址+token，完成回主线程刷新面板。
- (void)qishuiAutoFillSignerConfigWithCompletion:(void (^)(void))completion {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        [self qishuiRefreshSignerConfigForce:YES overwriteToken:NO];
        if (completion) dispatch_async(dispatch_get_main_queue(), completion);
    });
}

// 面板「刷新地址」：强制拉最新配置并允许覆盖轮换后的 token。
- (void)qishuiManualRefreshSignerConfigWithCompletion:(void (^)(void))completion {
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        BOOL changed = [self qishuiRefreshSignerConfigForce:YES overwriteToken:YES];
        AQTLog(@"[ui] 手动刷新签名机配置 changed=%d", changed ? 1 : 0);
        if (completion) dispatch_async(dispatch_get_main_queue(), completion);
    });
}

// 外部签名机：只送 {url,ua,body,deviceId}，Cookie 不出手机。
// allowRefresh=NO 用于非关键试探请求（mcheck/搜索）：取签失败不刷新配置、不覆盖 token、不刷日志。
- (BOOL)qishuiApplySignatureToRequest:(NSMutableURLRequest *)request
                             bodyData:(NSData *)bodyData
                         allowRefresh:(BOOL)allowRefresh
                              retried:(BOOL)retried
                           logFailure:(BOOL)logFailure {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSString *base = [[defaults stringForKey:@"aqt.signerURL"] ?: @""
        stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSString *token = [defaults stringForKey:@"aqt.signerToken"] ?: @"";
    if ((!token.length || !base.length) && !retried && allowRefresh) {
        [self qishuiRefreshSignerConfigForce:YES overwriteToken:NO];
        return [self qishuiApplySignatureToRequest:request bodyData:bodyData
                                     allowRefresh:allowRefresh retried:YES logFailure:logFailure];
    }
    if (!token.length) {
        if (logFailure) AQTLog(@"[qishui] 签名机 token 未自动填入（未登录汽水或开关关），留待补");
        return NO;
    }
    if (!base.length) {
        if (logFailure) AQTLog(@"[qishui] 签名机地址未取到，留待补");
        return NO;
    }
    while ([base hasSuffix:@"/"]) base = [base substringToIndex:base.length - 1];
    NSString *body = @"";
    if (bodyData.length) {
        body = [[NSString alloc] initWithData:bodyData encoding:NSUTF8StringEncoding] ?: @"";
    }
    NSDictionary *payload = @{
        @"url": request.URL.absoluteString ?: @"",
        @"ua": [request valueForHTTPHeaderField:@"User-Agent"] ?: @"",
        @"body": body,
        @"deviceId": [self qishuiDeviceID],
    };
    NSData *payloadData = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    if (!payloadData) return NO;
    NSMutableURLRequest *signRequest = [NSMutableURLRequest requestWithURL:
        [NSURL URLWithString:[base stringByAppendingString:@"/sign"]]];
    signRequest.HTTPMethod = @"POST";
    [signRequest setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [signRequest setValue:token forHTTPHeaderField:@"x-signer-token"];
    signRequest.HTTPBody = payloadData;
    NSDictionary *response = allowRefresh
        ? [self qishuiHTTP:signRequest]
        : [self qishuiHTTP:signRequest timeout:8];
    NSInteger status = [response[@"status"] integerValue];
    id parsed = response[@"data"]
        ? [NSJSONSerialization JSONObjectWithData:response[@"data"] options:0 error:nil]
        : nil;
    NSDictionary *headers = [parsed isKindOfClass:[NSDictionary class]]
        ? ((NSDictionary *)parsed)[@"headers"] : nil;
    NSString *helios = nil;
    NSString *medusa = nil;
    if ([headers isKindOfClass:[NSDictionary class]]) {
        for (id name in headers) {
            if (![name isKindOfClass:[NSString class]] || ![headers[name] isKindOfClass:[NSString class]]) continue;
            NSString *lower = [(NSString *)name lowercaseString];
            if ([lower isEqualToString:@"x-helios"]) helios = headers[name];
            else if ([lower isEqualToString:@"x-medusa"]) medusa = headers[name];
        }
    }
    if (response[@"error"] || status != 200
        || ![headers isKindOfClass:[NSDictionary class]]
        || !helios.length || !medusa.length) {
        if (logFailure) AQTLog(@"[qishui] 取签名失败 HTTP %ld，留待补", (long)status);
        // 地址/token 可能已轮换：强制拉新配置覆盖，变了立即重试一次。
        if (allowRefresh && !retried
            && [self qishuiRefreshSignerConfigForce:YES overwriteToken:YES])
            return [self qishuiApplySignatureToRequest:request bodyData:bodyData
                                         allowRefresh:allowRefresh retried:YES logFailure:logFailure];
        return NO;
    }
    for (id name in headers) {
        if ([name isKindOfClass:[NSString class]]
            && [headers[name] isKindOfClass:[NSString class]])
            [request setValue:headers[name] forHTTPHeaderField:name];
    }
    NSString *signatureShape = [NSString stringWithFormat:@"%lu/%lu/%lu",
        (unsigned long)[helios length], (unsigned long)[medusa length],
        (unsigned long)[self qishuiDeviceID].length];
    static NSMutableSet<NSString *> *seenSignatureShapes = nil;
    static dispatch_once_t shapeOnce;
    dispatch_once(&shapeOnce, ^{ seenSignatureShapes = [NSMutableSet set]; });
    if (![seenSignatureShapes containsObject:signatureShape] && seenSignatureShapes.count < 8) {
        [seenSignatureShapes addObject:signatureShape];
        AQTLog(@"[qishui] 已取签名 helios=%lu medusa=%lu device_id=%lu位",
               (unsigned long)[helios length], (unsigned long)[medusa length],
               (unsigned long)[self qishuiDeviceID].length);
    }
    return YES;
}

- (BOOL)qishuiApplySignatureToRequest:(NSMutableURLRequest *)request bodyData:(NSData *)bodyData {
    return [self qishuiApplySignatureToRequest:request bodyData:bodyData
                                  allowRefresh:YES retried:NO logFailure:YES];
}

// Antunes 内置公开签名协议（SodaM 默认签名器）：仅搜索请求兜底使用。
// 请求体 {url, method, body, headers, ts_ms}，Authorization: Bearer <token>；
// 返回 {headers:{x-helios,x-medusa,...}, ms_token?, a_bogus?}。只签不发 Cookie 到别处：
// headers 里带 Cookie 是送给我们自己发搜索请求用的，与 Antunes 自身 did 一致。
- (BOOL)aqt_applySodaMSignatureToRequest:(NSMutableURLRequest *)request {
    NSString *urlString = request.URL.absoluteString ?: @"";
    if (!urlString.length) return NO;
    NSMutableDictionary *headers = [NSMutableDictionary dictionary];
    NSString *ua = [request valueForHTTPHeaderField:@"User-Agent"] ?: @"LunaPC/4.0.0(604844871)";
    headers[@"User-Agent"] = ua;
    for (NSString *name in @[@"x-luna-background-type", @"x-luna-is-background-req",
                             @"x-luna-is-local-user", @"Content-Type", @"X-SS-STUB", @"Cookie"]) {
        NSString *value = [request valueForHTTPHeaderField:name];
        if (value.length) headers[name] = value;
    }
    long long ts = (long long)(NSDate.date.timeIntervalSince1970 * 1000);
    NSDictionary *payload = @{
        @"url": urlString,
        @"method": request.HTTPMethod ?: @"GET",
        @"body": @"",
        @"headers": headers,
        @"ts_ms": @(ts),
    };
    NSData *bodyData = [NSJSONSerialization dataWithJSONObject:payload options:0 error:nil];
    if (!bodyData) return NO;
    NSURL *signerURL = [NSURL URLWithString:AQTSodaMSignerURL];
    if (!signerURL) return NO;
    NSMutableURLRequest *signReq = [NSMutableURLRequest requestWithURL:signerURL
        cachePolicy:NSURLRequestReloadIgnoringLocalCacheData timeoutInterval:10];
    signReq.HTTPMethod = @"POST";
    [signReq setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [signReq setValue:[@"Bearer " stringByAppendingString:AQTSodaMSignerToken]
   forHTTPHeaderField:@"Authorization"];
    signReq.HTTPBody = bodyData;
    NSDictionary *response = [self qishuiHTTP:signReq timeout:10];
    NSInteger status = [response[@"status"] integerValue];
    if (response[@"error"] || status < 200 || status >= 300) return NO;
    NSData *data = response[@"data"];
    id parsed = data.length ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    if (![parsed isKindOfClass:[NSDictionary class]]) return NO;
    NSDictionary *dict = parsed;
    id okValue = dict[@"ok"];
    if ([okValue isKindOfClass:[NSNumber class]] && ![okValue boolValue]) return NO;
    NSMutableDictionary *returned = [NSMutableDictionary dictionary];
    if ([dict[@"headers"] isKindOfClass:[NSDictionary class]]) {
        [returned addEntriesFromDictionary:dict[@"headers"]];
    }
    for (id key in dict) {
        if ([key isKindOfClass:[NSString class]] && [dict[key] isKindOfClass:[NSString class]]
            && !returned[key]) {
            returned[key] = dict[key];
        }
    }
    NSString *helios = nil;
    NSString *medusa = nil;
    for (id key in returned) {
        if (![key isKindOfClass:[NSString class]] || ![returned[key] isKindOfClass:[NSString class]]) continue;
        NSString *lower = [(NSString *)key lowercaseString];
        if ([lower isEqualToString:@"x-helios"]) helios = returned[key];
        else if ([lower isEqualToString:@"x-medusa"]) medusa = returned[key];
    }
    if (!helios.length || !medusa.length
        || [helios rangeOfCharacterFromSet:NSCharacterSet.newlineCharacterSet].location != NSNotFound
        || [medusa rangeOfCharacterFromSet:NSCharacterSet.newlineCharacterSet].location != NSNotFound) {
        return NO;
    }
    [request setValue:helios forHTTPHeaderField:@"x-helios"];
    [request setValue:medusa forHTTPHeaderField:@"x-medusa"];
    NSMutableString *finalURL = [urlString mutableCopy];
    BOOL appended = NO;
    for (NSString *field in @[@"ms_token", @"a_bogus"]) {
        id value = dict[field];
        if (![value isKindOfClass:[NSString class]] || ![(NSString *)value length]) continue;
        NSString *name = [field isEqualToString:@"ms_token"] ? @"msToken" : @"a_bogus";
        NSString *sep = [finalURL containsString:@"?"] ? @"&" : @"?";
        [finalURL appendFormat:@"%@%@=%@", sep, name, AQTQueryEncoded(value)];
        appended = YES;
    }
    if (appended) {
        NSURL *newURL = [NSURL URLWithString:finalURL];
        if (newURL) request.URL = newURL;
    }
    return YES;
}

- (void)qishuiApplyStubToRequest:(NSMutableURLRequest *)request bodyData:(NSData *)bodyData {
    unsigned char digest[CC_MD5_DIGEST_LENGTH];
    CC_MD5(bodyData.bytes, (CC_LONG)bodyData.length, digest);
    NSMutableString *stub = [NSMutableString stringWithCapacity:CC_MD5_DIGEST_LENGTH * 2];
    for (int i = 0; i < CC_MD5_DIGEST_LENGTH; i++) [stub appendFormat:@"%02X", digest[i]];
    [request setValue:stub forHTTPHeaderField:@"X-SS-STUB"];
}

// 响应 body 脱敏摘要（前 200 字，cookie/session/token 值抹掉）。
- (NSString *)qishuiSanitizedBodySummary:(NSData *)data {
    if (!data.length) return @"";
    NSString *body = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding] ?: @"";
    NSRegularExpression *secret = [NSRegularExpression
        regularExpressionWithPattern:
            @"(?i)\"(cookie|sessionid|session_id|token|access_token|refresh_token)\"\\s*:\\s*\"[^\"]*\""
        options:0 error:nil];
    body = [secret stringByReplacingMatchesInString:body options:0
        range:NSMakeRange(0, body.length) withTemplate:@"\"$1\":\"***\""];
    body = [[body componentsSeparatedByCharactersInSet:
        NSCharacterSet.newlineCharacterSet] componentsJoinedByString:@" "];
    if (body.length > 200) body = [body substringToIndex:200];
    return body;
}

// 真正计时长通道：官方 getMediaPlayed 把最近播过曲目连实际播放毫秒 played_mills
// 随推荐流请求回传，服务端据此累计总时长。成功与否看回包 status_code。
- (BOOL)sendQishuiPlayedMediaForSegment:(NSDictionary *)segment
                            credentials:(NSDictionary<NSString *, NSString *> *)credentials
                               deviceID:(NSString *)deviceID {
    NSInteger cumulative = [segment[@"cumulativeSeconds"] integerValue];
    if (cumulative <= 0) cumulative = [segment[@"seconds"] integerValue];
    if (cumulative <= 0) return NO;
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSInteger feedCount = [defaults integerForKey:@"aqt.qishuiFeedCount"] + 1;
    [defaults setInteger:feedCount forKey:@"aqt.qishuiFeedCount"];
    NSDictionary *body = @{
        @"played_media": @[@{
            @"media_id": segment[@"trackID"] ?: @"",
            @"type": @"track", @"media_type": @"track",
            @"duration": @([segment[@"duration"] integerValue]),
            @"played_mills": @(cumulative * 1000),
        }],
        @"is_first_request": @NO,
        @"is_did_first_request": @NO,
        @"feed_counts": @{@"mix_session_count": @(feedCount)},
    };
    NSData *bodyData = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    if (!bodyData) return NO;
    NSString *url = [NSString stringWithFormat:
        @"https://api.qishui.com/luna/pc/feed/song-tab?%@",
        [self qishuiCommonQueryWithDeviceID:deviceID]];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:
        [NSURL URLWithString:url]];
    request.HTTPMethod = @"POST";
    [request setValue:@"application/json; charset=utf-8" forHTTPHeaderField:@"Content-Type"];
    [request setValue:@"LunaPC/4.0.0(604844871)" forHTTPHeaderField:@"User-Agent"];
    [request setValue:@"foreground" forHTTPHeaderField:@"x-luna-background-type"];
    [request setValue:@"0" forHTTPHeaderField:@"x-luna-is-background-req"];
    [request setValue:@"1" forHTTPHeaderField:@"x-luna-is-local-user"];
    [self qishuiApplyStubToRequest:request bodyData:bodyData];
    if (![self qishuiApplySignatureToRequest:request bodyData:bodyData]) return NO;
    NSString *cookieHeader = [self qishuiCookieHeaderWithCredentials:credentials];
    if (cookieHeader.length) [request setValue:cookieHeader forHTTPHeaderField:@"Cookie"];
    request.HTTPBody = bodyData;
    NSDictionary *response = [self qishuiHTTP:request];
    NSInteger status = [response[@"status"] integerValue];
    NSString *summary = [self qishuiSanitizedBodySummary:response[@"data"]];
    BOOL ok = !response[@"error"] && status >= 200 && status < 300;
    if (ok && [response[@"data"] length]) {
        id parsed = [NSJSONSerialization JSONObjectWithData:response[@"data"] options:0 error:nil];
        if ([parsed isKindOfClass:[NSDictionary class]]) {
            NSDictionary *dict = (NSDictionary *)parsed;
            for (NSString *key in @[@"status_code", @"code", @"err_code"]) {
                id value = dict[key];
                if ([value isKindOfClass:[NSNumber class]]
                    || [value isKindOfClass:[NSString class]]) {
                    if ([value integerValue] != 0) ok = NO;
                }
            }
        }
    }
    if (ok) {
        AQTLog(@"[qishui] played_media 已回传 trackID=%@ played_mills=%ld HTTP %ld",
               segment[@"trackID"], (long)(cumulative * 1000), (long)status);
    } else {
        AQTLog(@"[qishui] played_media 回传被拒 trackID=%@ played_mills=%ld HTTP %ld body=%@",
               segment[@"trackID"], (long)(cumulative * 1000), (long)status, summary);
    }
    return ok;
}

// 开播前 mcheck 试探（PC 4.0.0 抓包，在 play action 之前）。非阻塞容错：取签失败/拒签/
// HTTP 非 2xx/网络错都只记一条简短日志并跳过，不影响 start 段 mcs、最近播放与 play action。
- (void)qishuiTryMcheckForSegment:(NSDictionary *)segment
                      credentials:(NSDictionary<NSString *, NSString *> *)credentials
                         deviceID:(NSString *)deviceID {
    if (!AQTQishuiSyncEnabled()) return;
    NSString *trackID = segment[@"trackID"];
    if (!trackID.length) return;
    NSInteger durationSec = [segment[@"duration"] integerValue];
    NSDictionary *body = @{
        @"media_list": @[@{
            @"type": @"track",
            @"id": trackID,
            @"play_count": @{@"600": @0, @"3600": @0, @"86400": @0},
            @"attr": @{@"duration": @(MAX(0, durationSec) * 1000)},
        }],
        @"scene": @1,
        @"scene_name": @"track_reco",
        @"queue_type": @"daily_mix",
    };
    NSData *bodyData = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    if (!bodyData) return;
    NSString *url = [NSString stringWithFormat:
        @"https://api.qishui.com/luna/pc/mcheck?%@",
        [self qishuiCommonQueryWithDeviceID:deviceID]];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    request.HTTPMethod = @"POST";
    [request setValue:@"application/json; charset=utf-8" forHTTPHeaderField:@"Content-Type"];
    [request setValue:@"LunaPC/4.0.0(604844871)" forHTTPHeaderField:@"User-Agent"];
    [request setValue:@"foreground" forHTTPHeaderField:@"x-luna-background-type"];
    [request setValue:@"0" forHTTPHeaderField:@"x-luna-is-background-req"];
    [request setValue:@"1" forHTTPHeaderField:@"x-luna-is-local-user"];
    [self qishuiApplyStubToRequest:request bodyData:bodyData];
    if (![self qishuiApplySignatureToRequest:request bodyData:bodyData
                                allowRefresh:NO retried:NO logFailure:NO]) {
        AQTLog(@"[qishui] mcheck 跳过 trackID=%@（未取到签名）", trackID);
        return;
    }
    NSString *cookieHeader = [self qishuiCookieHeaderWithCredentials:credentials];
    if (cookieHeader.length) [request setValue:cookieHeader forHTTPHeaderField:@"Cookie"];
    request.HTTPBody = bodyData;
    NSDictionary *response = [self qishuiHTTP:request timeout:8];
    NSInteger status = [response[@"status"] integerValue];
    BOOL ok = !response[@"error"] && status >= 200 && status < 300;
    if (ok) {
        AQTLog(@"[qishui] mcheck trackID=%@ HTTP %ld", trackID, (long)status);
    } else {
        AQTLog(@"[qishui] mcheck 跳过 trackID=%@ HTTP %ld%@", trackID, (long)status,
               response[@"error"] ? [NSString stringWithFormat:@" err=%@", response[@"error"]] : @"");
    }
}

// 播放计数通道：开播发 /luna/pc/action play，服务端先有 play 记录，applog 时长才有归属曲目可累计。
- (BOOL)sendQishuiPlayActionForSegment:(NSDictionary *)segment
                           credentials:(NSDictionary<NSString *, NSString *> *)credentials
                              deviceID:(NSString *)deviceID {
    NSDictionary *body = @{@"actions": @[@{
        @"action_type": @"play", @"item_type": @"track",
        @"item_id": segment[@"trackID"] ?: @"",
        @"scene_name": @"track_reco", @"queue_type": @"daily_mix",
        @"sub_queue_type": @"",
        @"is_collected": @NO, @"need_report_feed": @NO,
        @"feed_request_id": @"", @"is_listen_video": @NO,
    }]};
    NSData *bodyData = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    if (!bodyData) return NO;
    NSString *url = [NSString stringWithFormat:
        @"https://api.qishui.com/luna/pc/action?%@",
        [self qishuiCommonQueryWithDeviceID:deviceID]];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    request.HTTPMethod = @"POST";
    [request setValue:@"application/json; charset=utf-8" forHTTPHeaderField:@"Content-Type"];
    [request setValue:@"LunaPC/4.0.0(604844871)" forHTTPHeaderField:@"User-Agent"];
    [self qishuiApplyStubToRequest:request bodyData:bodyData];
    if (![self qishuiApplySignatureToRequest:request bodyData:bodyData]) return NO;
    NSString *cookieHeader = [self qishuiCookieHeaderWithCredentials:credentials];
    if (cookieHeader.length) [request setValue:cookieHeader forHTTPHeaderField:@"Cookie"];
    request.HTTPBody = bodyData;
    NSDictionary *response = [self qishuiHTTP:request];
    NSInteger status = [response[@"status"] integerValue];
    BOOL ok = !response[@"error"] && status >= 200 && status < 300;
    if (ok && [response[@"data"] length]) {
        id parsed = [NSJSONSerialization JSONObjectWithData:response[@"data"] options:0 error:nil];
        if ([parsed isKindOfClass:[NSDictionary class]]) {
            NSDictionary *dict = (NSDictionary *)parsed;
            for (NSString *key in @[@"status_code", @"code", @"err_code"]) {
                id value = dict[key];
                if (([value isKindOfClass:[NSNumber class]]
                     || [value isKindOfClass:[NSString class]])
                    && [value integerValue] != 0) ok = NO;
            }
        }
    }
    if (ok) {
        AQTLog(@"[qishui] play action trackID=%@ HTTP %ld 已接受",
               segment[@"trackID"], (long)status);
    } else {
        AQTLog(@"[qishui] play action trackID=%@ HTTP %ld 被拒 body=%@",
               segment[@"trackID"], (long)status,
               [self qishuiSanitizedBodySummary:response[@"data"]]);
    }
    return ok;
}

// 诊断：/luna/me/music_wall 拉汽水官方总时长（listen_duration: total_duration / week_duration）
// 打进日志方便看官方数字涨没涨。300 秒节流。签名机不签该路径，沿用 CodaDurationTweak v0.6.13
// 实测可行的无签名带 Cookie 形态，仅诊断、不阻断主链路。
- (void)qishuiLogMusicWallWithCredentials:(NSDictionary<NSString *, NSString *> *)credentials
                                 deviceID:(NSString *)deviceID {
    if (!AQTQishuiSyncEnabled()) return;
    static NSTimeInterval lastMusicWallAt = 0;
    NSTimeInterval now = NSDate.date.timeIntervalSince1970;
    if (now - lastMusicWallAt < 300) return;
    lastMusicWallAt = now;
    NSDictionary *body = @{
        @"ab_param": @"", @"recent_rankings_version": @"", @"schema_extra": @"",
    };
    NSData *bodyData = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    if (!bodyData) return;
    NSString *url = [NSString stringWithFormat:
        @"https://api.qishui.com/luna/me/music_wall?%@",
        [self qishuiCommonQueryWithDeviceID:deviceID]];
    NSMutableURLRequest *request = [NSMutableURLRequest requestWithURL:[NSURL URLWithString:url]];
    request.HTTPMethod = @"POST";
    [request setValue:@"application/json; charset=utf-8" forHTTPHeaderField:@"Content-Type"];
    [request setValue:@"LunaPC/4.0.0(604844871)" forHTTPHeaderField:@"User-Agent"];
    [self qishuiApplyStubToRequest:request bodyData:bodyData];
    NSString *cookieHeader = [self qishuiCookieHeaderWithCredentials:credentials];
    if (cookieHeader.length) [request setValue:cookieHeader forHTTPHeaderField:@"Cookie"];
    request.HTTPBody = bodyData;
    NSDictionary *response = [self qishuiHTTP:request];
    NSInteger status = [response[@"status"] integerValue];
    NSData *data = response[@"data"];
    id parsed = data.length
        ? [NSJSONSerialization JSONObjectWithData:data options:0 error:nil] : nil;
    id listen = AQTFindJSONValue(parsed, @"listen_duration", 0);
    id total = listen ? AQTFindJSONValue(listen, @"total_duration", 0) : nil;
    id week = listen ? AQTFindJSONValue(listen, @"week_duration", 0) : nil;
    if (!total && listen && ![listen isKindOfClass:[NSDictionary class]]
        && ![listen isKindOfClass:[NSArray class]]) {
        total = listen;
    }
    if (total || week) {
        AQTLog(@"[qishui] music_wall HTTP %ld total_duration=%@ week_duration=%@ body=%@",
               (long)status, total ?: @"?", week ?: @"?",
               [self qishuiSanitizedBodySummary:data]);
    } else {
        AQTLog(@"[qishui] music_wall HTTP %ld body=%@",
               (long)status, [self qishuiSanitizedBodySummary:data]);
    }
}

// 发送一段：outcome 0=已发送 1=发送前失败留队 2=终局丢弃。
- (NSDictionary *)sendQishuiSegment:(NSDictionary *)segment {
    NSDictionary<NSString *, NSString *> *credentials = [self currentQishuiCredentials];
    NSString *cookie = credentials[@"cookie"] ?: @"";
    NSString *userID = credentials[@"userid"] ?: @"";
    NSString *sessionID = credentials[@"sessionid"] ?: @"";
    if (!credentials || (!cookie.length && !userID.length && !sessionID.length)) {
        return @{@"outcome": @1, @"reason": @"汽水凭证不可用（未登录）"};
    }
    NSString *deviceID = [self qishuiDeviceID];
    [self qishuiInstallID];
    static dispatch_once_t qishuiIdentityLogOnce;
    dispatch_once(&qishuiIdentityLogOnce, ^{
        NSCharacterSet *nonDigit = NSCharacterSet.decimalDigitCharacterSet.invertedSet;
        BOOL numeric = userID.length > 0
            && [userID rangeOfCharacterFromSet:nonDigit].location == NSNotFound;
        AQTLog(@"[qishui] 身份检查 user_id=%lu位(纯数字=%d) device_id=%lu位",
               (unsigned long)userID.length, numeric ? 1 : 0,
               (unsigned long)deviceID.length);
    });
    [self qishuiLogMusicWallWithCredentials:credentials deviceID:deviceID];
    BOOL isPlaying = ![segment[@"kind"] isEqualToString:@"duration"]
        || ![segment[@"final"] boolValue];
    NSDictionary *custom = @{
        @"pc_channel": @"official", @"scale_factor": @1.5,
        @"readable_os_version": @"10",
        @"is_playing": @(isPlaying), @"is_background": @0,
        @"background_type": @"foreground",
        @"user_login_status": @1, @"user_vip_status": @1,
        @"network_type": @"", @"os_arch": @"x64",
        @"pc_channel_vip_buy_qualification": @1,
        @"auto_startup": @0,
        @"running_duration": @((long long)([self qishuiLaunchDurationMS] / 1000)),
    };
    NSData *customData = [NSJSONSerialization dataWithJSONObject:custom options:0 error:nil];
    NSString *customJSON = customData
        ? [[NSString alloc] initWithData:customData encoding:NSUTF8StringEncoding] : @"{}";
    NSDictionary *body = @{
        @"caller": @"luna.desktop.client",
        @"user": @{
            @"user_unique_id": deviceID, @"user_type": @12,
            @"user_id": userID,
            @"user_is_auth": @YES, @"user_is_login": @YES,
            @"device_id": deviceID,
        },
        @"header": @{
            @"app_id": @386088, @"app_channel": @"master",
            @"channel": @"master", @"pc_channel": @"official",
            @"app_version": @"4.0.0", @"os_name": @"windows",
            @"os_version": @"10.0.22631",
            @"resolution": @"1707x1067",
            @"custom": customJSON,
        },
        @"events": [self qishuiEventsForSegment:segment],
    };
    NSData *bodyData = [NSJSONSerialization dataWithJSONObject:body options:0 error:nil];
    if (!bodyData) return @{@"outcome": @2, @"reason": @"applog 组装失败"};
    NSMutableURLRequest *request = [NSMutableURLRequest
        requestWithURL:[NSURL URLWithString:@"https://mcs.zijieapi.com/v1/json"]];
    request.HTTPMethod = @"POST";
    [request setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
    [request setValue:@"Cronet/TTNetVersion:992a646e 2026-06-12 QuicVersion:40cc763c 2025-07-01"
        forHTTPHeaderField:@"User-Agent"];
    [self qishuiApplyStubToRequest:request bodyData:bodyData];
    request.HTTPBody = bodyData; // 真机 applog 不带 Cookie，身份靠 user/device_id 归属
    NSDictionary *response = [self qishuiHTTP:request];
    NSInteger status = [response[@"status"] integerValue];
    static NSInteger mcsLogCount = 0;
    static NSTimeInterval mcsLastLoggedAt = 0;
    NSTimeInterval mcsNow = NSDate.date.timeIntervalSince1970;
    BOOL mcsAbnormal = response[@"error"] != nil || status < 200 || status >= 300;
    if (mcsAbnormal || mcsLogCount < 3 || mcsNow - mcsLastLoggedAt >= 60) {
        mcsLogCount++;
        mcsLastLoggedAt = mcsNow;
        AQTLog(@"[qishui] mcs HTTP %ld body=%@", (long)status,
               [self qishuiSanitizedBodySummary:response[@"data"]]);
    }
    if (response[@"error"]) {
        NSInteger code = [response[@"error"] integerValue];
        BOOL connectFailure = code == NSURLErrorSecureConnectionFailed
            || code == NSURLErrorCannotConnectToHost
            || code == NSURLErrorCannotFindHost
            || code == NSURLErrorDNSLookupFailed
            || code == NSURLErrorNotConnectedToInternet;
        return @{@"outcome": connectFailure ? @1 : @2,
                 @"reason": [NSString stringWithFormat:@"applog 网络错误 %ld", (long)code]};
    }
    if (status < 200 || status >= 300) {
        return @{@"outcome": @2,
                 @"reason": [NSString stringWithFormat:@"applog HTTP %ld", (long)status]};
    }
    // 开播段顺带写最近播放（带手机登录 cookie，可回读验证）。
    if ([segment[@"kind"] isEqualToString:@"start"] && (cookie.length || sessionID.length)) {
        NSString *recentURL = [NSString stringWithFormat:
            @"https://api.qishui.com/luna/me/recently-played?%@",
            [self qishuiCommonQueryWithDeviceID:deviceID]];
        NSDictionary *recentBody = @{@"track_ids": @[segment[@"trackID"]]};
        NSData *recentBodyData = [NSJSONSerialization dataWithJSONObject:recentBody options:0 error:nil];
        NSMutableURLRequest *recent = [NSMutableURLRequest requestWithURL:
            [NSURL URLWithString:recentURL]];
        recent.HTTPMethod = @"POST";
        [recent setValue:@"application/json" forHTTPHeaderField:@"Content-Type"];
        [recent setValue:@"LunaPC/4.0.0(604844871)" forHTTPHeaderField:@"User-Agent"];
        [recent setValue:@"https://www.qishui.com/" forHTTPHeaderField:@"Referer"];
        [self qishuiApplyStubToRequest:recent bodyData:recentBodyData];
        [recent setValue:[self qishuiCookieHeaderWithCredentials:credentials]
      forHTTPHeaderField:@"Cookie"];
        recent.HTTPBody = recentBodyData;
        NSDictionary *recentResponse = [self qishuiHTTP:recent];
        NSInteger recentStatus = [recentResponse[@"status"] integerValue];
        BOOL recentOK = !recentResponse[@"error"] && recentStatus >= 200 && recentStatus < 300;
        NSString *responseBody = [self qishuiSanitizedBodySummary:recentResponse[@"data"]];
        if (recentOK && [recentResponse[@"data"] length]) {
            id parsed = [NSJSONSerialization JSONObjectWithData:recentResponse[@"data"]
                                                          options:0 error:nil];
            if ([parsed isKindOfClass:[NSDictionary class]]) {
                NSDictionary *dict = (NSDictionary *)parsed;
                BOOL sawCode = NO;
                BOOL codeOK = YES;
                for (NSString *key in @[@"status_code", @"code", @"err_code"]) {
                    id value = dict[key];
                    if ([value isKindOfClass:[NSNumber class]]
                        || [value isKindOfClass:[NSString class]]) {
                        sawCode = YES;
                        if ([value integerValue] != 0) codeOK = NO;
                    }
                }
                id success = dict[@"success"];
                if ([success isKindOfClass:[NSNumber class]]) {
                    sawCode = YES;
                    if (![success boolValue]) codeOK = NO;
                }
                if (sawCode) recentOK = codeOK;
            }
        }
        AQTLog(@"[qishui] 最近播放%@ trackID=%@%@",
               recentOK ? @"已写入" : @"写入失败", segment[@"trackID"],
               recentOK ? @"" : [NSString stringWithFormat:@" HTTP %ld body=%@",
                                   (long)recentStatus, responseBody]);
    }
    if ([segment[@"kind"] isEqualToString:@"start"]) {
        [self qishuiTryMcheckForSegment:segment credentials:credentials deviceID:deviceID];
        BOOL actionOK = [self sendQishuiPlayActionForSegment:segment
                                                 credentials:credentials
                                                    deviceID:deviceID];
        if (!actionOK) return @{@"outcome": @1, @"reason": @"play action 未成功（签名/服务端），留待补"};
    }
    // 结算段另走 played_media 回传；body 非 0 判被拒、整段留待补。
    // 增量 <=0 的 finish 补发只发 mcs，不重复加 played_media/每日时长。
    if ([segment[@"kind"] isEqualToString:@"duration"]
        && [segment[@"seconds"] integerValue] > 0) {
        BOOL ok = [self sendQishuiPlayedMediaForSegment:segment
                                            credentials:credentials
                                               deviceID:deviceID];
        if (!ok) return @{@"outcome": @1, @"reason": @"played_media 被服务端拒绝，留待补"};
    }
    return @{@"outcome": @0, @"reason": @""};
}

#pragma mark - 启动

- (void)start {
    AQTLog(@"[boot] AntunesQishuiTweak %@ 注入，宿主 %@ %@",
           AQTVersion, NSBundle.mainBundle.bundleIdentifier ?: @"?",
           NSBundle.mainBundle.infoDictionary[@"CFBundleShortVersionString"] ?: @"?");
    [self enumerateCredentials];
    AQTLog(@"[sync] 汽水时长同步%@，简易日志%@",
           AQTQishuiSyncEnabled() ? @"开" : @"关",
           AQTSimpleLogEnabled() ? @"开" : @"关");
    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        [self qishuiRefreshSignerConfigForce:NO overwriteToken:NO];
    });
    [self pollNowPlaying];
    [self flushQishuiPendingSegments];
    __weak typeof(self) weakSelf = self;
    self.pollTimer = [NSTimer timerWithTimeInterval:0.5 repeats:YES block:^(NSTimer *timer) {
        [weakSelf pollNowPlaying];
    }];
    [NSRunLoop.mainRunLoop addTimer:self.pollTimer forMode:NSRunLoopCommonModes];
    NSNotificationCenter *center = NSNotificationCenter.defaultCenter;
    [center addObserverForName:UIApplicationDidBecomeActiveNotification object:nil queue:nil
                    usingBlock:^(NSNotification *note) {
        [[AQTObserver shared] pollNowPlaying];
        [[AQTObserver shared] flushQishuiPendingSegments];
    }];
    [center addObserverForName:UIApplicationDidEnterBackgroundNotification object:nil queue:nil
                    usingBlock:^(NSNotification *note) {
        AQTLog(@"[app] 进后台");
    }];
}

@end

// ---------------------------------------------------------------- swizzle

static void AQTSwizzle(Class cls, SEL original, SEL replacement) {
    Method originalMethod = class_getInstanceMethod(cls, original);
    Method replacementMethod = class_getInstanceMethod(cls, replacement);
    if (!originalMethod || !replacementMethod) {
        AQTLog(@"[swizzle] 找不到方法 %@ %@", NSStringFromClass(cls), NSStringFromSelector(original));
        return;
    }
    method_exchangeImplementations(originalMethod, replacementMethod);
}

@interface MPNowPlayingInfoCenter (AQT)
- (void)aqt_setNowPlayingInfo:(NSDictionary *)info;
@end

@implementation MPNowPlayingInfoCenter (AQT)
- (void)aqt_setNowPlayingInfo:(NSDictionary *)info {
    [self aqt_setNowPlayingInfo:info]; // 交换后即原实现
    NSDictionary *copy = [info copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        [[AQTObserver shared] processNowPlayingInfo:copy];
    });
}
@end

// ---------------------------------------------------------------- 日志页

typedef NS_ENUM(NSInteger, AQTLogFilter) {
    AQTLogFilterAll = 0,
    AQTLogFilterQishui,
    AQTLogFilterError,
};

// 简易模式保留的日志（boot/同步开关/汽水上报结果/待补/ui 入口）。
static BOOL AQTLogLineIsSimpleKept(NSString *line) {
    return [line containsString:@"[boot]"] || [line containsString:@"[sync]"]
        || [line containsString:@"[qishui]"] || [line containsString:@"[ui]"]
        || [line containsString:@"待补"];
}

// 异常行：失败/被拒/错误/异常/留队/留待补，或 HTTP 0/4xx/5xx。
static BOOL AQTLogLineIsError(NSString *line) {
    static NSArray<NSString *> *keywords = nil;
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        keywords = @[@"失败", @"被拒", @"错误", @"异常", @"留队", @"留待补",
                     @"未成功", @"不可用", @"丢弃", @"未取到", @"未自动填入", @"跳过"];
    });
    for (NSString *keyword in keywords) {
        if ([line containsString:keyword]) return YES;
    }
    for (NSString *code in @[@"HTTP 0", @"HTTP 4", @"HTTP 5"]) {
        if ([line containsString:code]) return YES;
    }
    return NO;
}

static BOOL AQTLogLineMatchesFilter(NSString *line, AQTLogFilter filter) {
    switch (filter) {
        case AQTLogFilterAll: return YES;
        case AQTLogFilterQishui: return [line containsString:@"[qishui]"];
        case AQTLogFilterError: return AQTLogLineIsError(line);
    }
    return YES;
}

static NSString *AQTLogFilterTitle(AQTLogFilter filter) {
    switch (filter) {
        case AQTLogFilterAll: return @"全部";
        case AQTLogFilterQishui: return @"汽水";
        case AQTLogFilterError: return @"异常";
    }
    return @"全部";
}

@interface AQTLogViewController : UIViewController
@property (nonatomic, strong) UITextView *textView;
@property (nonatomic, strong) UISwitch *simpleSwitch;
@property (nonatomic, strong) UISegmentedControl *filterControl;
@property (nonatomic, assign) AQTLogFilter logFilter;
@end

@implementation AQTLogViewController

- (NSArray<NSString *> *)filteredLines {
    NSString *log = [NSString stringWithContentsOfFile:AQTLogPath()
                                              encoding:NSUTF8StringEncoding error:nil] ?: @"";
    BOOL simple = AQTSimpleLogEnabled();
    NSMutableArray<NSString *> *kept = [NSMutableArray array];
    for (NSString *line in [log componentsSeparatedByString:@"\n"]) {
        if (!line.length) continue;
        if (simple && !AQTLogLineIsSimpleKept(line)) continue;
        if (!AQTLogLineMatchesFilter(line, self.logFilter)) continue;
        [kept addObject:line];
    }
    return kept;
}

- (NSString *)logHeaderForCount:(NSUInteger)count {
    return [NSString stringWithFormat:@"—— 日志（%@%@，%lu 行）——",
        AQTSimpleLogEnabled() ? @"简易 · " : @"详细 · ",
        AQTLogFilterTitle(self.logFilter), (unsigned long)count];
}

- (NSString *)displayedLog {
    NSArray<NSString *> *lines = [self filteredLines];
    NSString *header = [self logHeaderForCount:lines.count];
    if (!lines.count) {
        return [NSString stringWithFormat:@"%@\n（暂无匹配日志）", header];
    }
    return [NSString stringWithFormat:@"%@\n%@", header,
            [lines componentsJoinedByString:@"\n"]];
}

- (void)refreshText {
    self.textView.text = [NSString stringWithFormat:@"%@\n\n%@",
        [AQTObserver shared].statusSummary, [self displayedLog]];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"日志";
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    self.logFilter = AQTLogFilterAll;
    UILabel *label = [[UILabel alloc] initWithFrame:CGRectMake(16, 100, 220, 31)];
    label.text = @"简易日志";
    label.font = [UIFont systemFontOfSize:15];
    [self.view addSubview:label];
    self.simpleSwitch = [[UISwitch alloc] init];
    self.simpleSwitch.on = AQTSimpleLogEnabled();
    self.simpleSwitch.frame = CGRectMake(self.view.bounds.size.width - 67, 100, 51, 31);
    self.simpleSwitch.autoresizingMask = UIViewAutoresizingFlexibleLeftMargin;
    [self.simpleSwitch addTarget:self action:@selector(simpleSwitchChanged)
                forControlEvents:UIControlEventValueChanged];
    [self.view addSubview:self.simpleSwitch];
    self.filterControl = [[UISegmentedControl alloc] initWithItems:@[@"全部", @"汽水", @"异常"]];
    self.filterControl.frame = CGRectMake(12, 139, self.view.bounds.size.width - 24, 32);
    self.filterControl.autoresizingMask = UIViewAutoresizingFlexibleWidth;
    self.filterControl.selectedSegmentIndex = 0;
    [self.filterControl setTitleTextAttributes:@{NSFontAttributeName: [UIFont systemFontOfSize:12]}
                                      forState:UIControlStateNormal];
    [self.filterControl addTarget:self action:@selector(filterChanged)
                 forControlEvents:UIControlEventValueChanged];
    [self.view addSubview:self.filterControl];
    self.textView = [[UITextView alloc] initWithFrame:
        CGRectMake(0, 179, self.view.bounds.size.width, self.view.bounds.size.height - 179)];
    self.textView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    self.textView.editable = NO;
    self.textView.backgroundColor = UIColor.systemBackgroundColor;
    self.textView.textColor = UIColor.labelColor;
    self.textView.font = [UIFont monospacedSystemFontOfSize:11 weight:UIFontWeightRegular];
    [self.view addSubview:self.textView];
    [self refreshText];
    self.navigationItem.rightBarButtonItem =
        [[UIBarButtonItem alloc] initWithTitle:@"复制" style:UIBarButtonItemStylePlain
                                        target:self action:@selector(copyLog)];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self.navigationController setNavigationBarHidden:NO animated:animated];
    [self refreshText];
}

- (void)simpleSwitchChanged {
    [NSUserDefaults.standardUserDefaults setBool:self.simpleSwitch.on forKey:@"aqt.simpleLog"];
    AQTLog(@"[sync] 简易日志%@", self.simpleSwitch.on ? @"开" : @"关");
    [self refreshText];
}

- (void)filterChanged {
    self.logFilter = (AQTLogFilter)self.filterControl.selectedSegmentIndex;
    [self refreshText];
}

- (void)copyTextWithHeader:(NSString *)logText {
    UIPasteboard.generalPasteboard.string =
        [NSString stringWithFormat:@"%@\n\n%@", [AQTObserver shared].statusSummary, logText];
}

// 复制：可选当前筛选或全部日志（全部 = 原始日志文件，不受简易/筛选影响）。
- (void)copyLog {
    NSArray<NSString *> *filtered = [self filteredLines];
    NSString *filteredText = [self displayedLog];
    NSString *allLog = [NSString stringWithContentsOfFile:AQTLogPath()
                                                encoding:NSUTF8StringEncoding error:nil]
        ?: @"（暂无日志）";
    NSString *currentTitle = [NSString stringWithFormat:@"复制当前筛选（%@，%lu 行）",
        AQTLogFilterTitle(self.logFilter), (unsigned long)filtered.count];
    UIAlertController *sheet = [UIAlertController alertControllerWithTitle:nil
                                                                   message:nil
                                                            preferredStyle:UIAlertControllerStyleActionSheet];
    [sheet addAction:[UIAlertAction actionWithTitle:currentTitle
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        [self copyTextWithHeader:filteredText];
    }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"复制全部日志"
                                              style:UIAlertActionStyleDefault
                                            handler:^(UIAlertAction *action) {
        [self copyTextWithHeader:allLog];
    }]];
    [sheet addAction:[UIAlertAction actionWithTitle:@"取消" style:UIAlertActionStyleCancel handler:nil]];
    sheet.popoverPresentationController.barButtonItem = self.navigationItem.rightBarButtonItem;
    [self presentViewController:sheet animated:YES completion:nil];
}
@end

// ---------------------------------------------------------------- 设置面板（仅汽水）

@interface AQTPanelViewController : UIViewController
@property (nonatomic, strong) UISwitch *qishuiSwitch;
@property (nonatomic, strong) UITextField *signerURLField;
@property (nonatomic, strong) UITextField *signerTokenField;
@property (nonatomic, assign) BOOL signerAutoFillAttempted;
@end

@implementation AQTPanelViewController

- (NSString *)durationText:(NSInteger)seconds {
    NSInteger hours = seconds / 3600;
    NSInteger minutes = (seconds % 3600) / 60;
    if (hours > 0) return [NSString stringWithFormat:@"%ld 小时 %ld 分钟", (long)hours, (long)minutes];
    return [NSString stringWithFormat:@"%ld 分钟", (long)minutes];
}

- (NSString *)lastReportText:(double)lastAt {
    if (lastAt <= 0) return @"最近上报 暂无";
    NSTimeInterval delta = NSDate.date.timeIntervalSince1970 - lastAt;
    if (delta < 60) return @"最近上报 刚刚";
    if (delta < 3600) return [NSString stringWithFormat:@"最近上报 %ld 分钟前", (long)(delta / 60)];
    if (delta < 86400) return [NSString stringWithFormat:@"最近上报 %ld 小时前", (long)(delta / 3600)];
    return [NSString stringWithFormat:@"最近上报 %ld 天前", (long)(delta / 86400)];
}

- (UILabel *)label:(NSString *)text font:(UIFont *)font color:(UIColor *)color {
    UILabel *label = [[UILabel alloc] init];
    label.text = text;
    label.font = font;
    label.textColor = color;
    label.numberOfLines = 0;
    return label;
}

- (UIImageView *)icon:(NSString *)symbol size:(CGFloat)size color:(UIColor *)color {
    UIImageSymbolConfiguration *config =
        [UIImageSymbolConfiguration configurationWithPointSize:size weight:UIImageSymbolWeightSemibold];
    UIImageView *view = [[UIImageView alloc] initWithImage:
        [[UIImage systemImageNamed:symbol withConfiguration:config]
            imageWithTintColor:color renderingMode:UIImageRenderingModeAlwaysOriginal]];
    view.contentMode = UIViewContentModeScaleAspectFit;
    [view.widthAnchor constraintEqualToConstant:size + 6].active = YES;
    [view.heightAnchor constraintEqualToConstant:size + 6].active = YES;
    return view;
}

// 一列指标：大号粗体数值 + 下方灰色小标签。
- (UIStackView *)metricValue:(NSString *)value label:(NSString *)label {
    UILabel *valueLabel = [self label:value
                                 font:[UIFont systemFontOfSize:(value.length > 7 ? 14 : 18)
                                                         weight:UIFontWeightBold]
                                color:UIColor.labelColor];
    valueLabel.numberOfLines = 1;
    valueLabel.adjustsFontSizeToFitWidth = YES;
    valueLabel.minimumScaleFactor = 0.6;
    UILabel *caption = [self label:label font:[UIFont systemFontOfSize:12]
                             color:UIColor.secondaryLabelColor];
    UIStackView *column = [[UIStackView alloc] initWithArrangedSubviews:@[valueLabel, caption]];
    column.axis = UILayoutConstraintAxisVertical;
    column.spacing = 3;
    column.alignment = UIStackViewAlignmentLeading;
    return column;
}

- (void)rebuild {
    for (UIView *subview in [self.view.subviews copy]) [subview removeFromSuperview];
    AQTObserver *observer = [AQTObserver shared];
    NSDictionary *qishui = [observer statsForPlatform:@"qishui"];
    BOOL syncOn = AQTQishuiSyncEnabled();
    NSUInteger pending = [observer qishuiPendingSegments].count;
    BOOL loggedIn = [observer qishuiLoggedIn];
    NSString *status = !syncOn ? @"已关闭"
        : (pending > 0 ? @"等待同步" : (loggedIn ? @"已连接" : @"等待登录"));

    UILabel *heading = [self label:@"汽水听歌同步"
                              font:[UIFont systemFontOfSize:26 weight:UIFontWeightBold]
                             color:UIColor.labelColor];
    UIButton *close = [UIButton buttonWithType:UIButtonTypeSystem];
    [close setImage:[UIImage systemImageNamed:@"xmark.circle.fill"] forState:UIControlStateNormal];
    close.tintColor = UIColor.secondaryLabelColor;
    [close addTarget:self action:@selector(dismiss) forControlEvents:UIControlEventTouchUpInside];
    UIStackView *titleStack = [[UIStackView alloc] initWithArrangedSubviews:@[
        [self icon:@"chart.bar.fill" size:24
             color:[UIColor colorWithRed:0.20 green:0.55 blue:1.0 alpha:1]],
        heading]];
    titleStack.axis = UILayoutConstraintAxisHorizontal;
    titleStack.spacing = 12;
    titleStack.alignment = UIStackViewAlignmentCenter;
    titleStack.translatesAutoresizingMaskIntoConstraints = NO;
    close.translatesAutoresizingMaskIntoConstraints = NO;
    UIView *header = [[UIView alloc] init];
    [header addSubview:titleStack];
    [header addSubview:close];
    [NSLayoutConstraint activateConstraints:@[
        [titleStack.centerXAnchor constraintEqualToAnchor:header.centerXAnchor],
        [titleStack.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
        [header.heightAnchor constraintEqualToConstant:44],
        [close.trailingAnchor constraintEqualToAnchor:header.trailingAnchor],
        [close.centerYAnchor constraintEqualToAnchor:header.centerYAnchor],
    ]];

    // 汽水卡片：图标 + 粗体名 + 开关，三列指标 + 云端行 + 说明 + 最近上报。
    UIView *card = [[UIView alloc] init];
    card.backgroundColor = UIColor.secondarySystemBackgroundColor;
    card.layer.cornerRadius = 22;
    UILabel *name = [self label:@"汽水音乐" font:[UIFont systemFontOfSize:17 weight:UIFontWeightSemibold]
                          color:UIColor.labelColor];
    UIImageView *platformIcon = [self icon:@"drop.fill" size:18 color:UIColor.labelColor];
    UISwitch *toggle = [[UISwitch alloc] init];
    toggle.on = syncOn;
    [toggle addTarget:self action:@selector(qishuiSwitchChanged)
     forControlEvents:UIControlEventValueChanged];
    self.qishuiSwitch = toggle;
    UIStackView *titleRow = [[UIStackView alloc] initWithArrangedSubviews:@[
        platformIcon, name, [[UIView alloc] init], toggle]];
    titleRow.axis = UILayoutConstraintAxisHorizontal;
    titleRow.spacing = 8;
    titleRow.alignment = UIStackViewAlignmentCenter;
    UIStackView *metrics = [[UIStackView alloc] initWithArrangedSubviews:@[
        [self metricValue:[self durationText:[qishui[@"seconds"] integerValue]] label:@"本机已提交"],
        [self metricValue:[NSString stringWithFormat:@"%@", qishui[@"songs"]] label:@"歌曲数"],
        [self metricValue:status label:@"状态"]]];
    metrics.axis = UILayoutConstraintAxisHorizontal;
    metrics.distribution = UIStackViewDistributionFillEqually;
    metrics.spacing = 10;
    metrics.alignment = UIStackViewAlignmentTop;
    UILabel *cloudLabel = [self label:@"汽水音乐本周云端听歌：—" font:[UIFont systemFontOfSize:13]
                                color:UIColor.secondaryLabelColor];
    NSString *desc = @"播放歌曲达到有效时长后，插件按歌名与歌手匹配汽水曲目并提交实际收听时长。汽水按周结算，官方统计有延迟，入账结果以官方统计为准。";
    UILabel *descLabel = [self label:desc font:[UIFont systemFontOfSize:13]
                               color:UIColor.secondaryLabelColor];
    NSMutableParagraphStyle *style = [[NSMutableParagraphStyle alloc] init];
    style.lineSpacing = 4;
    descLabel.attributedText = [[NSAttributedString alloc] initWithString:desc
        attributes:@{NSFontAttributeName: descLabel.font,
                     NSForegroundColorAttributeName: descLabel.textColor,
                     NSParagraphStyleAttributeName: style}];
    UILabel *last = [self label:[self lastReportText:[qishui[@"lastAt"] doubleValue]]
                           font:[UIFont systemFontOfSize:12]
                          color:UIColor.tertiaryLabelColor];
    UIStackView *stack = [[UIStackView alloc] initWithArrangedSubviews:@[
        titleRow, metrics, cloudLabel, descLabel, last]];
    stack.axis = UILayoutConstraintAxisVertical;
    stack.spacing = 12;
    [stack setCustomSpacing:14 afterView:titleRow];
    [stack setCustomSpacing:12 afterView:metrics];
    [stack setCustomSpacing:12 afterView:descLabel];
    stack.translatesAutoresizingMaskIntoConstraints = NO;
    [card addSubview:stack];
    [NSLayoutConstraint activateConstraints:@[
        [stack.topAnchor constraintEqualToAnchor:card.topAnchor constant:16],
        [stack.leadingAnchor constraintEqualToAnchor:card.leadingAnchor constant:16],
        [stack.trailingAnchor constraintEqualToAnchor:card.trailingAnchor constant:-16],
        [stack.bottomAnchor constraintEqualToAnchor:card.bottomAnchor constant:-16],
    ]];

    // 汽水签名机设置：地址/token 存 NSUserDefaults（aqt.*），token 不进日志。
    UIView *signerCard = [[UIView alloc] init];
    signerCard.backgroundColor = UIColor.secondarySystemBackgroundColor;
    signerCard.layer.cornerRadius = 22;
    UILabel *signerTitle = [self label:@"汽水签名机"
                                  font:[UIFont systemFontOfSize:17 weight:UIFontWeightSemibold]
                                 color:UIColor.labelColor];
    UILabel *signerDesc = [self label:@"汽水时长请求需动态签名。登录汽水并打开汽水时长开关后，地址与 token 会自动拉取填入，Cookie 不会发给签名服务。"
                                 font:[UIFont systemFontOfSize:13]
                                color:UIColor.secondaryLabelColor];
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    UITextField *urlField = [[UITextField alloc] init];
    urlField.placeholder = @"https://签名服务地址";
    urlField.text = [defaults stringForKey:@"aqt.signerURL"] ?: @"";
    urlField.keyboardType = UIKeyboardTypeURL;
    urlField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    urlField.autocorrectionType = UITextAutocorrectionTypeNo;
    urlField.borderStyle = UITextBorderStyleRoundedRect;
    urlField.font = [UIFont systemFontOfSize:14];
    self.signerURLField = urlField;
    UITextField *tokenField = [[UITextField alloc] init];
    tokenField.placeholder = @"签名 token";
    tokenField.text = [defaults stringForKey:@"aqt.signerToken"] ?: @"";
    tokenField.secureTextEntry = YES;
    tokenField.autocapitalizationType = UITextAutocapitalizationTypeNone;
    tokenField.autocorrectionType = UITextAutocorrectionTypeNo;
    tokenField.borderStyle = UITextBorderStyleRoundedRect;
    tokenField.font = [UIFont systemFontOfSize:14];
    self.signerTokenField = tokenField;
    UIButton *saveButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [saveButton setTitle:@"保存签名设置" forState:UIControlStateNormal];
    saveButton.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    [saveButton.heightAnchor constraintEqualToConstant:40].active = YES;
    [saveButton addTarget:self action:@selector(saveSignerSettings)
        forControlEvents:UIControlEventTouchUpInside];
    UIButton *refreshButton = [UIButton buttonWithType:UIButtonTypeSystem];
    [refreshButton setTitle:@"刷新地址" forState:UIControlStateNormal];
    refreshButton.titleLabel.font = [UIFont systemFontOfSize:15 weight:UIFontWeightSemibold];
    [refreshButton.heightAnchor constraintEqualToConstant:40].active = YES;
    [refreshButton addTarget:self action:@selector(refreshSignerTapped)
        forControlEvents:UIControlEventTouchUpInside];
    UIStackView *buttonRow = [[UIStackView alloc] initWithArrangedSubviews:@[saveButton, refreshButton]];
    buttonRow.axis = UILayoutConstraintAxisHorizontal;
    buttonRow.distribution = UIStackViewDistributionFillEqually;
    buttonRow.spacing = 10;
    UIStackView *signerStack = [[UIStackView alloc] initWithArrangedSubviews:@[
        signerTitle, signerDesc, urlField, tokenField, buttonRow]];
    signerStack.axis = UILayoutConstraintAxisVertical;
    signerStack.spacing = 10;
    signerStack.translatesAutoresizingMaskIntoConstraints = NO;
    [signerCard addSubview:signerStack];
    [NSLayoutConstraint activateConstraints:@[
        [signerStack.topAnchor constraintEqualToAnchor:signerCard.topAnchor constant:16],
        [signerStack.leadingAnchor constraintEqualToAnchor:signerCard.leadingAnchor constant:16],
        [signerStack.trailingAnchor constraintEqualToAnchor:signerCard.trailingAnchor constant:-16],
        [signerStack.bottomAnchor constraintEqualToAnchor:signerCard.bottomAnchor constant:-16],
    ]];

    // 已登录汽水+开关开但 token 还空：自动填入后刷新面板显示。
    if (!self.signerAutoFillAttempted && syncOn
        && ![defaults stringForKey:@"aqt.signerToken"].length) {
        self.signerAutoFillAttempted = YES;
        __weak typeof(self) weakSelf = self;
        [observer qishuiAutoFillSignerConfigWithCompletion:^{
            [weakSelf rebuild];
        }];
    }

    UIButton *logButton = [UIButton buttonWithType:UIButtonTypeSystem];
    logButton.backgroundColor = UIColor.secondarySystemBackgroundColor;
    logButton.layer.cornerRadius = 16;
    [logButton setTitle:@"查看日志" forState:UIControlStateNormal];
    [logButton setTitleColor:UIColor.labelColor forState:UIControlStateNormal];
    logButton.titleLabel.font = [UIFont systemFontOfSize:15];
    [logButton.heightAnchor constraintEqualToConstant:46].active = YES;
    [logButton addTarget:self action:@selector(openLog)
        forControlEvents:UIControlEventTouchUpInside];

    UIStackView *content = [[UIStackView alloc] initWithArrangedSubviews:@[
        header, card, signerCard, logButton]];
    content.axis = UILayoutConstraintAxisVertical;
    content.spacing = 12;
    [content setCustomSpacing:16 afterView:header];
    content.translatesAutoresizingMaskIntoConstraints = NO;

    UIScrollView *scroll = [[UIScrollView alloc] init];
    scroll.translatesAutoresizingMaskIntoConstraints = NO;
    scroll.alwaysBounceVertical = YES;
    [self.view addSubview:scroll];
    [scroll addSubview:content];
    UILayoutGuide *safe = self.view.safeAreaLayoutGuide;
    [NSLayoutConstraint activateConstraints:@[
        [scroll.topAnchor constraintEqualToAnchor:safe.topAnchor],
        [scroll.leadingAnchor constraintEqualToAnchor:self.view.leadingAnchor],
        [scroll.trailingAnchor constraintEqualToAnchor:self.view.trailingAnchor],
        [scroll.bottomAnchor constraintEqualToAnchor:self.view.bottomAnchor],
        [content.topAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.topAnchor constant:18],
        [content.leadingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.leadingAnchor constant:20],
        [content.trailingAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.trailingAnchor constant:-20],
        [content.bottomAnchor constraintEqualToAnchor:scroll.contentLayoutGuide.bottomAnchor constant:-32],
        [content.widthAnchor constraintEqualToAnchor:scroll.frameLayoutGuide.widthAnchor constant:-40],
    ]];
}

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"汽水听歌同步";
    self.view.backgroundColor = UIColor.systemBackgroundColor;
    [self rebuild];
}

- (void)traitCollectionDidChange:(UITraitCollection *)previous {
    [super traitCollectionDidChange:previous];
    if ([self.traitCollection hasDifferentColorAppearanceComparedToTraitCollection:previous])
        [self rebuild];
}

- (void)viewWillAppear:(BOOL)animated {
    [super viewWillAppear:animated];
    [self.navigationController setNavigationBarHidden:YES animated:animated];
    [self rebuild];
}

- (void)openLog {
    [self.navigationController pushViewController:[[AQTLogViewController alloc] init]
                                         animated:YES];
}

- (void)qishuiSwitchChanged {
    [NSUserDefaults.standardUserDefaults setBool:self.qishuiSwitch.on forKey:@"aqt.qishuiSync"];
    AQTLog(@"[sync] 汽水时长同步%@", self.qishuiSwitch.on ? @"开" : @"关");
    if (self.qishuiSwitch.on) {
        // 开开关即自动拉地址+token（已登录汽水时），填完补发待补。
        __weak typeof(self) weakSelf = self;
        [[AQTObserver shared] qishuiAutoFillSignerConfigWithCompletion:^{
            [[AQTObserver shared] flushQishuiPendingSegments];
            [weakSelf rebuild];
        }];
    }
    [self rebuild];
}

- (void)saveSignerSettings {
    NSUserDefaults *defaults = NSUserDefaults.standardUserDefaults;
    NSString *url = [self.signerURLField.text ?: @""
        stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    NSString *token = [self.signerTokenField.text ?: @""
        stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    [defaults setObject:url forKey:@"aqt.signerURL"];
    [defaults setObject:token forKey:@"aqt.signerToken"];
    [self.view endEditing:YES];
    AQTLog(@"[qishui] 签名设置已保存 configured=%@", (url.length && token.length) ? @"YES" : @"NO");
    if (url.length && token.length) [[AQTObserver shared] flushQishuiPendingSegments];
}

- (void)refreshSignerTapped {
    [self.view endEditing:YES];
    __weak typeof(self) weakSelf = self;
    [[AQTObserver shared] qishuiManualRefreshSignerConfigWithCompletion:^{
        [weakSelf rebuild];
    }];
}

- (void)dismiss { [self dismissViewControllerAnimated:YES completion:nil]; }
@end

// ---------------------------------------------------------------- 手势入口

static UIWindow *AQTKeyWindow(void) {
    UIWindow *fallback = nil;
    for (UIScene *scene in UIApplication.sharedApplication.connectedScenes) {
        if (![scene isKindOfClass:[UIWindowScene class]]) continue;
        for (UIWindow *window in ((UIWindowScene *)scene).windows) {
            if (window.isKeyWindow) return window;
            if (!fallback) fallback = window;
        }
    }
    return fallback;
}

// 手势 target/delegate 用常驻单例，避免 VC 释放后悬空。
@interface AQTOpenPanelTarget : NSObject <UIGestureRecognizerDelegate>
+ (instancetype)shared;
- (void)openPanel;
- (void)handleTwoFingerTap:(UITapGestureRecognizer *)gesture;
- (void)handleTwoFingerLongPress:(UILongPressGestureRecognizer *)gesture;
@end

@implementation AQTOpenPanelTarget
+ (instancetype)shared {
    static AQTOpenPanelTarget *instance;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ instance = [[AQTOpenPanelTarget alloc] init]; });
    return instance;
}
- (void)openPanel {
    UIViewController *top = AQTKeyWindow().rootViewController;
    if (!top) {
        AQTLog(@"[ui] 无 rootViewController，无法打开面板");
        return;
    }
    while (top.presentedViewController) {
        top = top.presentedViewController;
        if ([top isKindOfClass:[UINavigationController class]] &&
            [((UINavigationController *)top).topViewController isKindOfClass:[AQTPanelViewController class]]) {
            return; // 面板已在顶层，不重复 present
        }
    }
    AQTPanelViewController *panel = [[AQTPanelViewController alloc] init];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:panel];
    [top presentViewController:nav animated:YES completion:nil];
}
- (void)handleTwoFingerTap:(UITapGestureRecognizer *)gesture {
    if (gesture.state != UIGestureRecognizerStateEnded) return;
    AQTLog(@"[ui] 双指轻点，打开面板");
    [self openPanel];
}
- (void)handleTwoFingerLongPress:(UILongPressGestureRecognizer *)gesture {
    if (gesture.state != UIGestureRecognizerStateBegan) return;
    AQTLog(@"[ui] 双指长按，打开面板");
    [self openPanel];
}
// 与宿主手势同时识别，不抢触摸：双指手势不影响页面自身操作。
- (BOOL)gestureRecognizer:(UIGestureRecognizer *)gestureRecognizer
    shouldRecognizeSimultaneouslyWithGestureRecognizer:(UIGestureRecognizer *)otherGestureRecognizer {
    return YES;
}
@end

// 给 window 挂双指轻点 + 双指长按（每 window 只挂一次，关联对象打标）。
static void AQTInstallGestureIfNeeded(UIWindow *window) {
    if (!window) return;
    static const void *kAQTTapKey = &kAQTTapKey;
    static const void *kAQTLongPressKey = &kAQTLongPressKey;
    BOOL installed = NO;
    if (!objc_getAssociatedObject(window, kAQTTapKey)) {
        UITapGestureRecognizer *tap =
            [[UITapGestureRecognizer alloc] initWithTarget:[AQTOpenPanelTarget shared]
                                                     action:@selector(handleTwoFingerTap:)];
        tap.numberOfTouchesRequired = 2;
        tap.cancelsTouchesInView = NO;
        tap.delegate = [AQTOpenPanelTarget shared];
        [window addGestureRecognizer:tap];
        objc_setAssociatedObject(window, kAQTTapKey, tap, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        installed = YES;
    }
    if (!objc_getAssociatedObject(window, kAQTLongPressKey)) {
        UILongPressGestureRecognizer *gesture =
            [[UILongPressGestureRecognizer alloc] initWithTarget:[AQTOpenPanelTarget shared]
                                                          action:@selector(handleTwoFingerLongPress:)];
        gesture.numberOfTouchesRequired = 2;
        gesture.minimumPressDuration = 0.8;
        gesture.cancelsTouchesInView = NO;
        gesture.delegate = [AQTOpenPanelTarget shared];
        [window addGestureRecognizer:gesture];
        objc_setAssociatedObject(window, kAQTLongPressKey, gesture, OBJC_ASSOCIATION_RETAIN_NONATOMIC);
        installed = YES;
    }
    if (installed) AQTLog(@"[ui] 双指轻点/长按手势已挂 window");
}

@interface UIViewController (AQT)
- (void)aqt_viewDidAppear:(BOOL)animated;
@end

@implementation UIViewController (AQT)
- (void)aqt_viewDidAppear:(BOOL)animated {
    [self aqt_viewDidAppear:animated]; // 交换后即原实现
    NSString *className = NSStringFromClass([self class]);
    static NSMutableSet<NSString *> *seenClasses;
    static dispatch_once_t once;
    dispatch_once(&once, ^{ seenClasses = [NSMutableSet set]; });
    if (![seenClasses containsObject:className] && seenClasses.count < 60) {
        [seenClasses addObject:className];
        AQTLog(@"[vc] %@", className);
    }
    // window 可能新建/更换，每次 appear 检查补挂双指手势。
    AQTInstallGestureIfNeeded(self.view.window ?: AQTKeyWindow());
}
@end

// ---------------------------------------------------------------- 入口

__attribute__((constructor))
static void AQTInit(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        AQTSwizzle([MPNowPlayingInfoCenter class],
                   @selector(setNowPlayingInfo:),
                   @selector(aqt_setNowPlayingInfo:));
        AQTSwizzle([UIViewController class],
                   @selector(viewDidAppear:),
                   @selector(aqt_viewDidAppear:));
        [[AQTObserver shared] start];
        AQTInstallGestureIfNeeded(AQTKeyWindow());
    });
}
