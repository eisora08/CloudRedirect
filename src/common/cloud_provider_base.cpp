// Shared OAuth2 provider logic.

#include "cloud_provider_base.h"
#include "json.h"
#include "log.h"

#include <charconv>
#include <ctime>
#include <thread>
#include <chrono>
#include <atomic>
#include <random>

using HttpUtil::HttpResp;

// HTTP 429/403 hit counter for batch throughput telemetry.
std::atomic<uint64_t> g_rateLimitHits{0};

// In-flight upload byte cap (see header). Default 24 MB; overridden from
// config.json "upload_inflight_mb" at DLL init.
std::atomic<uint64_t> g_uploadInFlightCapBytes{24ull << 20};

namespace {

int64_t SteadyNowMs() {
    using namespace std::chrono;
    return (int64_t)duration_cast<milliseconds>(
        steady_clock::now().time_since_epoch()).count();
}

// Set only when a provider returns a hard 403 quota error. 0 means inactive.
std::atomic<int64_t> g_quotaCooldownUntilMs{0};

// Escalation state: repeated quota hits after a cooldown mean the shared
// per-user quota has not recovered yet, so the next park should be longer.
std::atomic<int> g_quotaHitStreak{0};
std::atomic<int64_t> g_lastQuotaHitMs{0};

int NextQuotaCooldownSeconds() {
    // Must exceed the longest cooldown (300s): otherwise a probe fired at the
    // end of a 300s park lands outside the window and resets the escalation,
    // so an externally exhausted shared quota is re-probed every minute.
    constexpr int64_t kStreakWindowMs = 15 * 60 * 1000;
    int64_t now = SteadyNowMs();
    int64_t last = g_lastQuotaHitMs.load(std::memory_order_relaxed);
    int streak = (now - last > kStreakWindowMs)
        ? 0 : g_quotaHitStreak.load(std::memory_order_relaxed);
    streak += 1;
    g_quotaHitStreak.store(streak, std::memory_order_relaxed);
    g_lastQuotaHitMs.store(now, std::memory_order_relaxed);
    if (streak <= 1) return 60;
    if (streak == 2) return 120;
    return 300;
}

// A synthetic 403 body so IsRateLimited() still classifies the response as a
// quota error (callers must not mistake it for a permissions failure).
HttpResp QuotaCooldownResponse() {
    HttpResp r;
    r.status = 403;
    r.body = "{\"error\":{\"code\":403,\"errors\":[{\"reason\":\"rateLimitExceeded\"}]}}";
    return r;
}

} // namespace

void EnterQuotaCooldown(int seconds) {
    if (seconds < 0) {
        seconds = NextQuotaCooldownSeconds();
    } else if (seconds == 0) {
        seconds = 60;
    }
    int64_t until = SteadyNowMs() + (int64_t)seconds * 1000;
    int64_t cur = g_quotaCooldownUntilMs.load(std::memory_order_relaxed);
    while (cur < until &&
           !g_quotaCooldownUntilMs.compare_exchange_weak(
               cur, until, std::memory_order_relaxed)) {
    }
}

bool QuotaCooldownActive() {
    return g_quotaCooldownUntilMs.load(std::memory_order_relaxed) > SteadyNowMs();
}

int64_t QuotaCooldownRemainingMs() {
    int64_t rem = g_quotaCooldownUntilMs.load(std::memory_order_relaxed) - SteadyNowMs();
    return rem > 0 ? rem : 0;
}

// ── ParsePath ──────────────────────────────────────────────────────────────

bool CloudProviderBase::ParsePath(const std::string& path,
                                   uint32_t& accountId, uint32_t& appId,
                                   std::string& relFilename) {
    size_t s1 = path.find('/');
    size_t accountEnd = (s1 != std::string::npos) ? s1 : path.size();
    auto r1 = std::from_chars(path.data(), path.data() + accountEnd, accountId);
    if (r1.ec != std::errc{}) return false;
    if (r1.ptr != path.data() + accountEnd) return false;

    if (s1 == std::string::npos || s1 + 1 >= path.size()) {
        appId = kNoAppId;
        relFilename.clear();
        return true;
    }

    size_t s2 = path.find('/', s1 + 1);
    size_t appEnd = (s2 != std::string::npos) ? s2 : path.size();
    auto r2 = std::from_chars(path.data() + s1 + 1, path.data() + appEnd, appId);
    if (r2.ec != std::errc{}) return false;
    if (r2.ptr != path.data() + appEnd) return false;
    if (appId == kNoAppId) return false;  // reserved sentinel must not collide

    relFilename = (s2 != std::string::npos && s2 + 1 < path.size())
                  ? path.substr(s2 + 1) : std::string();
    return true;
}

// ── ThrottleApiCall ────────────────────────────────────────────────────────

void CloudProviderBase::ThrottleApiCall() {
    using namespace std::chrono;
    uint64_t desired, last;
    do {
        last = m_lastApiCallTick.load(std::memory_order_acquire);
        uint64_t now = (uint64_t)duration_cast<milliseconds>(
            steady_clock::now().time_since_epoch()).count();
        // 60ms min spacing (~16 req/s); headroom over Google's ~10 req/s soft limit.
        desired = (last != 0 && now < last + 60) ? last + 60 : now;
    } while (!m_lastApiCallTick.compare_exchange_weak(last, desired,
                std::memory_order_acq_rel, std::memory_order_acquire));
    uint64_t now = (uint64_t)duration_cast<milliseconds>(
        steady_clock::now().time_since_epoch()).count();
    if (now < desired)
        std::this_thread::sleep_for(milliseconds(desired - now));
}

// ── Token lifecycle ────────────────────────────────────────────────────────

bool CloudProviderBase::LoadTokens() {
    if (!m_tokenStore) {
        LOG("%s LoadTokens: no token store configured", LogTag());
        return false;
    }
    auto content = m_tokenStore->Read(m_tokenPath);
    if (content.empty()) {
        // Token store already logged the specific error
        return false;
    }
    auto j = Json::Parse(content);
    m_tok.access = j["access_token"].str();
    m_tok.refresh = j["refresh_token"].str();
    m_tok.expiresAt = j["expires_at"].integer();
    if (m_tok.refresh.empty()) {
        LOG("%s LoadTokens: token file exists but refresh_token is empty/missing", LogTag());
        return false;
    }
    return true;
}

bool CloudProviderBase::SaveTokens() {
    if (!m_tokenStore) return false;
    auto obj = Json::Object();
    obj.objVal["access_token"] = Json::String(m_tok.access);
    obj.objVal["refresh_token"] = Json::String(m_tok.refresh);
    obj.objVal["expires_at"] = Json::Number((double)m_tok.expiresAt);

    std::string json = Json::Stringify(obj);
    if (!m_tokenStore->Write(m_tokenPath, json)) {
        LOG("%s WARNING: SaveTokens failed (write error)", LogTag());
        return false;
    }
    return true;
}

bool CloudProviderBase::TokenValid() const {
    return !m_tok.access.empty() && (int64_t)time(nullptr) < m_tok.expiresAt - 60;
}

bool CloudProviderBase::RefreshAccessToken() {
    std::string refreshTok;
    {
        std::lock_guard<std::mutex> lock(m_mtx);
        refreshTok = m_tok.refresh;
    }

    std::string body = BuildRefreshBody(refreshTok);
    auto r = Request("POST", TokenEndpointHost(), TokenEndpointPath(), body,
                     {"Content-Type: application/x-www-form-urlencoded"});
    if (r.status != 200) {
        LOG("%s Token refresh failed: HTTP %d", LogTag(), r.status);
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            m_lastRefreshFailTime = (int64_t)time(nullptr);
        }
        if (m_authFailureCb) m_authFailureCb(AuthFailureName());
        return false;
    }
    auto j = Json::Parse(r.body);
    std::string newAccess = j["access_token"].str();
    if (newAccess.empty()) {
        LOG("%s Token refresh response missing access_token", LogTag());
        {
            std::lock_guard<std::mutex> lock(m_mtx);
            m_lastRefreshFailTime = (int64_t)time(nullptr);
        }
        if (m_authFailureCb) m_authFailureCb(AuthFailureName());
        return false;
    }
    int64_t expiresIn = j["expires_in"].integer();
    auto newRefresh = j["refresh_token"].str();

    std::lock_guard<std::mutex> lock(m_mtx);
    m_tok.access = std::move(newAccess);
    m_tok.expiresAt = (int64_t)time(nullptr) + expiresIn;
    if (!newRefresh.empty()) m_tok.refresh = std::move(newRefresh);
    if (!SaveTokens()) {
        LOG("%s WARNING: rotated refresh token may be lost if process crashes!", LogTag());
    }
    m_lastRefreshFailTime = 0;
    LOG("%s Token refreshed, valid for %lld s", LogTag(), (long long)expiresIn);
    return true;
}

std::string CloudProviderBase::GetAccessToken() {
    std::unique_lock<std::mutex> lock(m_mtx);

    if (TokenValid()) return m_tok.access;
    if (m_tok.refresh.empty()) {
        LOG("%s GetAccessToken: no refresh token", LogTag());
        if (m_authFailureCb) m_authFailureCb(AuthFailureName());
        return {};
    }

    if (m_refreshing) {
        if (!m_refreshCv.wait_for(lock, std::chrono::seconds(30),
                                   [this] { return !m_refreshing; })) {
            LOG("%s GetAccessToken: timed out waiting for in-flight refresh", LogTag());
            return {};
        }
        if (TokenValid()) return m_tok.access;
        LOG("%s GetAccessToken: other thread refresh failed", LogTag());
        return {};
    }

    if (m_lastRefreshFailTime > 0 &&
        (int64_t)time(nullptr) - m_lastRefreshFailTime < REFRESH_BACKOFF_SECS) {
        LOG("%s GetAccessToken: in backoff period", LogTag());
        return {};
    }

    m_refreshing = true;
    lock.unlock();

    bool ok = RefreshAccessToken();

    lock.lock();
    m_refreshing = false;
    m_refreshCv.notify_all();

    if (!ok) return {};
    return m_tok.access;
}

// ── Transport delegation ───────────────────────────────────────────────────

HttpResp CloudProviderBase::Request(const char* method, const char* host,
                                     const std::string& path,
                                     const std::string& body,
                                     const std::vector<std::string>& hdrs) {
    if (!m_transport || !m_transport->IsReady()) return {};
    return m_transport->Request(method, host, path, body, hdrs);
}

HttpResp CloudProviderBase::RequestUrl(const char* method, const std::string& fullUrl,
                                        const std::string& body,
                                        const std::vector<std::string>& hdrs) {
    if (!m_transport || !m_transport->IsReady()) return {};
    return m_transport->RequestUrl(method, fullUrl, body, hdrs);
}

HttpResp CloudProviderBase::AuthenticatedGetWithRedirect(const std::string& path) {
    auto token = GetAccessToken();
    if (token.empty()) return {};
    if (!m_transport || !m_transport->IsReady()) return {};

    ThrottleApiCall();
    std::string authHeader = "Authorization: Bearer " + token;
    return m_transport->AuthenticatedGetWithRedirect(ApiHost(), path, authHeader);
}

// ── API request with retry ─────────────────────────────────────────────────

HttpResp CloudProviderBase::ApiGet(const std::string& path) {
    return ApiRequest("GET", path, {}, {});
}

HttpResp CloudProviderBase::ApiRequest(const char* method, const std::string& path,
                                        const std::string& body,
                                        const std::string& contentType) {
    // Exponential backoff with jitter: base 1s, factor 2x, up to 5 attempts.
    // Retries on rate-limit (429 / 403+rateLimitExceeded) AND timeout (HTTP 0).
    static constexpr int kMaxAttempts = 5;
    static thread_local std::mt19937 rng{std::random_device{}()};

    HttpResp lastResp;
    for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
        if (attempt > 0) {
            int baseMs = 1000 * (1 << (attempt - 1)); // 1s, 2s, 4s, 8s
            int jitter = std::uniform_int_distribution<int>(0, baseMs / 2)(rng);
            int delayMs = baseMs + jitter;
            LOG("%s Backoff %s %s: attempt %d, waiting %dms",
                LogTag(), method, path.c_str(), attempt + 1, delayMs);
            std::this_thread::sleep_for(std::chrono::milliseconds(delayMs));
        }
        if (QuotaCooldownActive()) {
            LOG("%s Quota cooldown active (%llds left), failing %s %s fast",
                LogTag(),
                (long long)((QuotaCooldownRemainingMs() + 999) / 1000),
                method, path.c_str());
            return QuotaCooldownResponse();
        }
        auto token = GetAccessToken();
        if (token.empty()) {
            LOG("%s ApiRequest: no access token for %s %s", LogTag(), method, path.c_str());
            return {};
        }
        ThrottleApiCall();
        std::vector<std::string> hdrs = {"Authorization: Bearer " + token};
        if (!contentType.empty())
            hdrs.push_back("Content-Type: " + contentType);
        lastResp = Request(method, ApiHost(), path, body, hdrs);
        // A rejected TLS handshake or untrusted certificate fails identically on every attempt.
        if (lastResp.tlsFailure) {
            LOG("%s TLS failure for %s %s, not retrying", LogTag(), method, path.c_str());
            return lastResp;
        }
        bool rateLimited = IsRateLimited(lastResp.status, lastResp.body);
        bool timedOut = (lastResp.status == 0);
        if (!rateLimited && !timedOut) {
            // A real answer proves the quota is usable again: drop the
            // escalation so the next exhaustion starts back at 60s.
            g_quotaHitStreak.store(0, std::memory_order_relaxed);
            g_lastQuotaHitMs.store(0, std::memory_order_relaxed);
            return lastResp;
        }
        if (rateLimited)
            g_rateLimitHits.fetch_add(1, std::memory_order_relaxed);
        if (rateLimited && lastResp.status == 403) {
            // Per-user quota exhausted for this minute: retrying now is useless
            // and multiplies cost across every worker. Fail the call, park all
            // provider traffic for a minute, and let the caller's own retry
            // (queue backoff / app-level fallback) pick it up afterwards.
            EnterQuotaCooldown();
            LOG("%s Quota exhausted (HTTP 403) for %s %s; pausing provider calls for %llds",
                LogTag(), method, path.c_str(),
                (long long)((QuotaCooldownRemainingMs() + 999) / 1000));
            return lastResp;
        }
        LOG("%s %s (%s attempt %d, HTTP %d), retrying",
            LogTag(), rateLimited ? "Rate limited" : "Timeout",
            method, attempt + 1, lastResp.status);
    }
    LOG("%s Retries exhausted for %s %s (HTTP %d)", LogTag(), method, path.c_str(), lastResp.status);
    return lastResp;
}

// ── Init / Shutdown / IsAuthenticated ──────────────────────────────────────

bool CloudProviderBase::InitSession(const std::string& tokenPath) {
    m_tokenPath = tokenPath;

    m_tokenStore = CreateTokenStore();
    m_transport = CreateHttpTransport(LogTag());

    if (!m_transport->Init()) {
        LOG("%s Transport init failed", LogTag());
        return false;
    }

    if (LoadTokens()) {
        LOG("%s Tokens loaded from %s", LogTag(), tokenPath.c_str());
    } else {
        LOG("%s No tokens at %s -- authenticate via the CloudRedirect UI",
            LogTag(), tokenPath.c_str());
    }
    return true;
}

bool CloudProviderBase::Init(const std::string& configPath) {
    if (m_initialized) return true;
    m_initialized = InitSession(configPath);
    if (m_initialized)
        LOG("%s Initialized (tokens: %s)", ProviderTag(), configPath.c_str());
    else
        LOG("%s Init failed", ProviderTag());
    return m_initialized;
}

void CloudProviderBase::Shutdown() {
    m_initialized = false;
    // Transport stays alive until unique_ptr destructor (after inflight drain).
    LOG("%s Shutdown", ProviderTag());
}

bool CloudProviderBase::IsAuthenticated() const {
    std::lock_guard<std::mutex> lock(m_mtx);
    return m_initialized && !m_tok.refresh.empty();
}
