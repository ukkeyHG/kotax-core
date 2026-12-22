// Copyright (c) 2026 The KotaX Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// KotaX Core (KTXC) DIP4 Stratum v1 Solo Mining Bridge (GhostRider)
// Standalone native C++20 implementation (zero Python / zero external DLL deps).

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
using socket_t = SOCKET;
static constexpr socket_t INVALID_SOCK = INVALID_SOCKET;
static inline void close_socket(socket_t s) { closesocket(s); }
static inline void set_socket_timeout_ms(socket_t s, int ms) {
    DWORD tv = static_cast<DWORD>(ms);
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
}
#else
#include <arpa/inet.h>
#include <cerrno>
#include <netdb.h>
#include <signal.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
using socket_t = int;
static constexpr socket_t INVALID_SOCK = -1;
static inline void close_socket(socket_t s) { close(s); }
static inline void set_socket_timeout_ms(socket_t s, int ms) {
    struct timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
}
#endif

#include <arith_uint256.h>
#include <crypto/sha256.h>
#include <hash_ghostrider.h>
#include <uint256.h>
#include <univalue.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

static constexpr const char* BRIDGE_VERSION = "1.0.0";
static constexpr const char* B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
static constexpr const char* COINBASE_TAG = "/KotaXSolo/";
static constexpr const char* GENESIS_TEST_MERKLE_BE = "21b6954de2c5615606b7bcac62409525591a463f76df096d3df847f91bd22c4f";
static constexpr const char* GENESIS_TEST_EXPECTED_POW_BE = "0000f362c592045cc898fdb4802b513d76adb3bdda10bc7247621b1c6810dbef";

std::atomic<bool> g_running{true};
std::mutex g_log_mutex;

void log_line(const std::string& msg) {
    std::lock_guard<std::mutex> lk(g_log_mutex);
    std::cout << msg << std::endl;
}

#ifdef _WIN32
BOOL WINAPI win_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        g_running.store(false);
        return TRUE;
    }
    return FALSE;
}
#else
void posix_sig_handler(int) {
    g_running.store(false);
}
#endif

static inline std::string trim(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

static inline std::string to_lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

static inline void append_u8(std::vector<uint8_t>& out, uint8_t v) {
    out.push_back(v);
}

static inline void append_u16_le(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
}

static inline void append_u32_le(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back(static_cast<uint8_t>(v & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((v >> 24) & 0xFF));
}

static inline void append_u64_le(std::vector<uint8_t>& out, uint64_t v) {
    for (int i = 0; i < 8; ++i) {
        out.push_back(static_cast<uint8_t>((v >> (i * 8)) & 0xFF));
    }
}

static inline void append_bytes(std::vector<uint8_t>& out, const uint8_t* p, size_t n) {
    out.insert(out.end(), p, p + n);
}

static inline void append_vec(std::vector<uint8_t>& out, const std::vector<uint8_t>& v) {
    out.insert(out.end(), v.begin(), v.end());
}

void encode_varint(std::vector<uint8_t>& out, uint64_t n) {
    if (n < 0xFD) {
        append_u8(out, static_cast<uint8_t>(n));
    } else if (n <= 0xFFFF) {
        append_u8(out, 0xFD);
        append_u16_le(out, static_cast<uint16_t>(n));
    } else if (n <= 0xFFFFFFFFULL) {
        append_u8(out, 0xFE);
        append_u32_le(out, static_cast<uint32_t>(n));
    } else {
        append_u8(out, 0xFF);
        append_u64_le(out, n);
    }
}

std::string to_hex(const uint8_t* data, size_t len) {
    static constexpr char lut[] = "0123456789abcdef";
    std::string out;
    out.reserve(len * 2);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(lut[(data[i] >> 4) & 0x0F]);
        out.push_back(lut[data[i] & 0x0F]);
    }
    return out;
}

std::string to_hex(const std::vector<uint8_t>& v) {
    return to_hex(v.data(), v.size());
}

std::string format_hex_u32(uint32_t v) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%08x", v);
    return std::string(buf);
}

int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

bool parse_hex(const std::string& hex, std::vector<uint8_t>& out) {
    if ((hex.size() % 2) != 0) return false;
    out.clear();
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = hex_val(hex[i]);
        int lo = hex_val(hex[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return true;
}

std::vector<uint8_t> reverse_bytes(const std::vector<uint8_t>& v) {
    return std::vector<uint8_t>(v.rbegin(), v.rend());
}

std::string base64_encode(const std::string& in) {
    static constexpr char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    int val = 0;
    int valb = -6;
    for (unsigned char c : in) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(tbl[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) out.push_back(tbl[((val << 8) >> (valb + 8)) & 0x3F]);
    while (out.size() % 4) out.push_back('=');
    return out;
}

std::array<uint8_t, 32> sha256d(const uint8_t* data, size_t len) {
    std::array<uint8_t, 32> h1{};
    std::array<uint8_t, 32> h2{};
    CSHA256().Write(data, len).Finalize(h1.data());
    CSHA256().Write(h1.data(), h1.size()).Finalize(h2.data());
    return h2;
}

std::array<uint8_t, 32> sha256d(const std::vector<uint8_t>& v) {
    return sha256d(v.data(), v.size());
}

std::vector<uint8_t> encode_bip34_height(int64_t height) {
    std::vector<uint8_t> out;
    if (height == 0) {
        out.push_back(0x00);
        return out;
    }
    if (height >= 1 && height <= 16) {
        out.push_back(static_cast<uint8_t>(0x50 + height));
        return out;
    }
    std::vector<uint8_t> b;
    uint64_t val = static_cast<uint64_t>(height);
    while (val > 0) {
        b.push_back(static_cast<uint8_t>(val & 0xFF));
        val >>= 8;
    }
    if (b.back() & 0x80) b.push_back(0x00);
    out.push_back(static_cast<uint8_t>(b.size()));
    append_vec(out, b);
    return out;
}

bool base58check_decode(const std::string& addr, uint8_t& version_out, std::array<uint8_t, 20>& h160_out) {
    if (addr.empty()) return false;
    std::vector<uint8_t> b256;
    b256.reserve(addr.size());
    for (char ch : addr) {
        const char* p = std::strchr(B58_ALPHABET, ch);
        if (!p || ch == '\0') return false;
        int carry = static_cast<int>(p - B58_ALPHABET);
        for (auto it = b256.rbegin(); it != b256.rend(); ++it) {
            carry += 58 * static_cast<int>(*it);
            *it = static_cast<uint8_t>(carry & 0xFF);
            carry >>= 8;
        }
        while (carry > 0) {
            b256.insert(b256.begin(), static_cast<uint8_t>(carry & 0xFF));
            carry >>= 8;
        }
    }
    size_t leading_ones = 0;
    while (leading_ones < addr.size() && addr[leading_ones] == '1') ++leading_ones;

    std::vector<uint8_t> full(leading_ones, 0);
    append_vec(full, b256);
    if (full.size() != 25) return false;

    auto chk = sha256d(full.data(), 21);
    if (std::memcmp(chk.data(), full.data() + 21, 4) != 0) return false;

    version_out = full[0];
    std::memcpy(h160_out.data(), full.data() + 1, 20);
    return true;
}

std::optional<std::vector<uint8_t>> address_to_script(const std::string& addr, const std::string& network) {
    uint8_t ver = 0;
    std::array<uint8_t, 20> h160{};
    if (!base58check_decode(addr, ver, h160)) return std::nullopt;

    auto make_p2pkh = [&]() {
        std::vector<uint8_t> s;
        s.reserve(25);
        s.push_back(0x76);
        s.push_back(0xA9);
        s.push_back(0x14);
        append_bytes(s, h160.data(), 20);
        s.push_back(0x88);
        s.push_back(0xAC);
        return s;
    };
    auto make_p2sh = [&]() {
        std::vector<uint8_t> s;
        s.reserve(23);
        s.push_back(0xA9);
        s.push_back(0x14);
        append_bytes(s, h160.data(), 20);
        s.push_back(0x87);
        return s;
    };

    if (network == "main") {
        if (ver == 45) return make_p2pkh(); // K...
        if (ver == 48) return make_p2sh();  // L...
    } else {
        if (ver == 140 || ver == 111) return make_p2pkh(); // y... / m,n...
        if (ver == 19 || ver == 196) return make_p2sh();
    }
    return std::nullopt;
}

arith_uint256 ghostrider_diff1() {
    arith_uint256 d;
    d.SetCompact(0x1f00ffff); // 0x0000FFFF << 208
    return d;
}

arith_uint256 bits_to_target(const std::string& bits_hex) {
    uint32_t bits = static_cast<uint32_t>(std::stoul(bits_hex, nullptr, 16));
    arith_uint256 target;
    target.SetCompact(bits);
    return target;
}

arith_uint256 double_to_arith256(double value) {
    if (!(value > 0.0) || std::isnan(value)) return arith_uint256(0);
    if (std::isinf(value)) {
        arith_uint256 mx;
        return ~mx;
    }
    int exp = 0;
    double mant_d = std::frexp(value, &exp); // value = mant_d * 2^exp, 0.5 <= mant_d < 1
    if (exp <= 0) return arith_uint256(0);
    if (exp >= 256) {
        arith_uint256 mx;
        return ~mx;
    }
    uint64_t mant = static_cast<uint64_t>(std::ldexp(mant_d, 53));
    arith_uint256 out(mant);
    int shift = exp - 53;
    if (shift > 0) {
        out <<= static_cast<unsigned int>(shift);
    } else if (shift < 0) {
        out >>= static_cast<unsigned int>(-shift);
    }
    return out;
}

std::string reverse_prevhash_stratum(const std::string& prevhash_be_hex) {
    if (prevhash_be_hex.size() != 64) return prevhash_be_hex;
    std::string out;
    out.reserve(64);
    for (int i = 56; i >= 0; i -= 8) {
        out.append(prevhash_be_hex, static_cast<size_t>(i), 8);
    }
    return out;
}

std::vector<std::string> build_merkle_branch(const std::vector<std::array<uint8_t, 32>>& tx_hashes_le) {
    std::vector<std::string> branch;
    if (tx_hashes_le.empty()) return branch;

    // index 0 is placeholder for coinbase
    std::vector<std::array<uint8_t, 32>> level;
    level.reserve(tx_hashes_le.size() + 1);
    level.push_back(std::array<uint8_t, 32>{});
    for (const auto& h : tx_hashes_le) level.push_back(h);

    while (level.size() > 1) {
        branch.push_back(to_hex(level[1].data(), 32));
        if ((level.size() % 2) == 1) {
            level.push_back(level.back());
        }
        std::vector<std::array<uint8_t, 32>> next_level;
        next_level.push_back(std::array<uint8_t, 32>{});
        for (size_t i = 2; i < level.size(); i += 2) {
            uint8_t buf[64];
            std::memcpy(buf, level[i].data(), 32);
            std::memcpy(buf + 32, level[i + 1].data(), 32);
            next_level.push_back(sha256d(buf, 64));
        }
        level = std::move(next_level);
    }
    return branch;
}

std::array<uint8_t, 32> compute_merkle_root(const std::vector<uint8_t>& coinbase_bin, const std::vector<std::string>& branch_hex) {
    auto cur = sha256d(coinbase_bin);
    std::vector<uint8_t> bh;
    for (const auto& b : branch_hex) {
        if (!parse_hex(b, bh) || bh.size() != 32) continue;
        uint8_t buf[64];
        std::memcpy(buf, cur.data(), 32);
        std::memcpy(buf + 32, bh.data(), 32);
        cur = sha256d(buf, 64);
    }
    return cur;
}

std::string default_datadir() {
#ifdef _WIN32
    const char* appdata = std::getenv("APPDATA");
    if (appdata && appdata[0] != '\0') {
        return std::string(appdata) + "\\KotaXCore";
    }
    const char* profile = std::getenv("USERPROFILE");
    if (profile && profile[0] != '\0') {
        return std::string(profile) + "\\KotaXCore";
    }
    return ".";
#else
    const char* home = std::getenv("HOME");
    if (home && home[0] != '\0') {
        return std::string(home) + "/.kotaxcore";
    }
    return ".kotaxcore";
#endif
}

std::string join_path(const std::string& a, const std::string& b) {
    if (a.empty()) return b;
    char last = a.back();
    if (last == '/' || last == '\\') return a + b;
#ifdef _WIN32
    if (a.find('\\') != std::string::npos) return a + "\\" + b;
#endif
    return a + "/" + b;
}

int default_rpc_port(const std::string& network) {
    if (network == "testnet") return 44568;
    if (network == "regtest") return 54568;
    return 34568;
}

std::string cookie_subdir(const std::string& network) {
    if (network == "testnet") return "testnet3";
    if (network == "regtest") return "regtest";
    return "";
}

bool send_all(socket_t s, const char* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
#ifdef _WIN32
        int rc = send(s, data + sent, static_cast<int>(len - sent), 0);
#else
        ssize_t rc = send(s, data + sent, len - sent, MSG_NOSIGNAL);
#endif
        if (rc <= 0) return false;
        sent += static_cast<size_t>(rc);
    }
    return true;
}

std::string decode_chunked(const std::string& body) {
    std::string out;
    size_t pos = 0;
    while (pos < body.size()) {
        size_t eol = body.find("\r\n", pos);
        if (eol == std::string::npos) break;
        std::string size_str = trim(body.substr(pos, eol - pos));
        size_t semi = size_str.find(';');
        if (semi != std::string::npos) size_str = size_str.substr(0, semi);
        size_t chunk_len = 0;
        try {
            chunk_len = std::stoul(size_str, nullptr, 16);
        } catch (...) {
            break;
        }
        pos = eol + 2;
        if (chunk_len == 0) break;
        if (pos + chunk_len > body.size()) break;
        out.append(body, pos, chunk_len);
        pos += chunk_len;
        if (pos + 2 <= body.size() && body[pos] == '\r' && body[pos + 1] == '\n') {
            pos += 2;
        }
    }
    return out;
}

class RpcClient {
public:
    RpcClient(const std::string& url,
              std::optional<std::string> user,
              std::optional<std::string> pass,
              const std::string& cookie_path)
        : m_user(std::move(user)), m_pass(std::move(pass)), m_cookie_path(cookie_path) {
        parse_url(url);
    }

    UniValue call(const std::string& method, const UniValue& params) {
        uint64_t req_id = 0;
        {
            std::lock_guard<std::mutex> lk(m_mutex);
            req_id = ++m_id;
        }

        UniValue req(UniValue::VOBJ);
        req.pushKV("jsonrpc", "1.0");
        req.pushKV("id", req_id);
        req.pushKV("method", method);
        req.pushKV("params", params);
        std::string body = req.write();

        std::string auth = auth_header();
        std::ostringstream http;
        http << "POST " << m_path << " HTTP/1.1\r\n"
             << "Host: " << m_host_header << "\r\n"
             << "Content-Type: application/json\r\n"
             << "Authorization: " << auth << "\r\n"
             << "Content-Length: " << body.size() << "\r\n"
             << "Connection: close\r\n"
             << "\r\n"
             << body;
        std::string req_str = http.str();

        socket_t s = connect_tcp();
        if (s == INVALID_SOCK) {
            throw std::runtime_error("Could not connect to RPC " + m_host + ":" + m_port);
        }
        set_socket_timeout_ms(s, 30000);

        if (!send_all(s, req_str.data(), req_str.size())) {
            close_socket(s);
            throw std::runtime_error("Failed sending RPC request for " + method);
        }

        std::string resp;
        char buf[8192];
        while (true) {
#ifdef _WIN32
            int n = recv(s, buf, static_cast<int>(sizeof(buf)), 0);
#else
            ssize_t n = recv(s, buf, sizeof(buf), 0);
#endif
            if (n > 0) {
                resp.append(buf, static_cast<size_t>(n));
            } else {
                break;
            }
        }
        close_socket(s);

        size_t hdr_end = resp.find("\r\n\r\n");
        if (hdr_end == std::string::npos) {
            throw std::runtime_error("Invalid HTTP response calling " + method);
        }
        std::string hdrs = resp.substr(0, hdr_end);
        std::string rbody = resp.substr(hdr_end + 4);

        size_t first_eol = hdrs.find("\r\n");
        std::string status_line = (first_eol == std::string::npos) ? hdrs : hdrs.substr(0, first_eol);
        int status_code = 0;
        {
            std::istringstream iss(status_line);
            std::string proto;
            iss >> proto >> status_code;
        }
        if (to_lower(hdrs).find("transfer-encoding: chunked") != std::string::npos) {
            rbody = decode_chunked(rbody);
        }

        UniValue parsed;
        if (!parsed.read(rbody) || !parsed.isObject()) {
            throw std::runtime_error("HTTP " + std::to_string(status_code) + " calling " + method + ": " + rbody);
        }
        const UniValue& err = parsed.find_value("error");
        if (!err.isNull()) {
            throw std::runtime_error("RPC error calling " + method + ": " + err.write());
        }
        return parsed.find_value("result");
    }

private:
    std::string m_host;
    std::string m_port;
    std::string m_path;
    std::string m_host_header;
    std::optional<std::string> m_user;
    std::optional<std::string> m_pass;
    std::string m_cookie_path;
    std::mutex m_mutex;
    uint64_t m_id{0};

    void parse_url(const std::string& url) {
        std::string u = url;
        if (u.rfind("http://", 0) == 0) {
            u = u.substr(7);
        } else if (u.rfind("https://", 0) == 0) {
            throw std::runtime_error("HTTPS RPC URL is not supported by kotax-solo-bridge; use http://");
        }
        size_t slash = u.find('/');
        std::string authority = (slash == std::string::npos) ? u : u.substr(0, slash);
        m_path = (slash == std::string::npos) ? "/" : u.substr(slash);
        m_host_header = authority;

        if (!authority.empty() && authority.front() == '[') {
            size_t rb = authority.find(']');
            if (rb == std::string::npos) throw std::runtime_error("Invalid IPv6 RPC URL: " + url);
            m_host = authority.substr(1, rb - 1);
            if (rb + 1 < authority.size() && authority[rb + 1] == ':') {
                m_port = authority.substr(rb + 2);
            } else {
                m_port = "80";
            }
        } else {
            size_t colon = authority.rfind(':');
            if (colon != std::string::npos) {
                m_host = authority.substr(0, colon);
                m_port = authority.substr(colon + 1);
            } else {
                m_host = authority;
                m_port = "80";
            }
        }
    }

    std::string auth_header() const {
        std::string creds;
        if (m_user.has_value() && m_pass.has_value()) {
            creds = *m_user + ":" + *m_pass;
        } else {
            std::ifstream f(m_cookie_path, std::ios::binary);
            if (!f.is_open()) {
                throw std::runtime_error("RPC credentials missing and cookie file not found: " + m_cookie_path);
            }
            std::ostringstream ss;
            ss << f.rdbuf();
            creds = trim(ss.str());
            if (creds.empty()) {
                throw std::runtime_error("RPC cookie file is empty: " + m_cookie_path);
            }
        }
        return "Basic " + base64_encode(creds);
    }

    socket_t connect_tcp() const {
        struct addrinfo hints{};
        hints.ai_family = AF_UNSPEC;
        hints.ai_socktype = SOCK_STREAM;
        struct addrinfo* res = nullptr;
        if (getaddrinfo(m_host.c_str(), m_port.c_str(), &hints, &res) != 0) {
            return INVALID_SOCK;
        }
        socket_t sock = INVALID_SOCK;
        for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
            sock = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (sock == INVALID_SOCK) continue;
            if (connect(sock, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) {
                break;
            }
            close_socket(sock);
            sock = INVALID_SOCK;
        }
        freeaddrinfo(res);
        return sock;
    }
};

struct Job {
    std::string job_id;
    int64_t height{0};
    uint32_t version{0};
    std::string version_hex;
    std::string prevhash_be;
    std::string prevhash_stratum;
    std::string bits_hex;
    uint32_t curtime{0};
    std::string ntime_hex;
    std::vector<std::string> branch_hex;
    std::vector<std::vector<uint8_t>> tx_raw_list;
    arith_uint256 block_target;
    double block_diff{0.0};
    double share_diff{0.0};
    arith_uint256 share_target;
    std::vector<uint8_t> coinb_prefix;
    uint64_t out_count{0};
    int64_t miner_value{0};
    std::vector<uint8_t> coinb_suffix_tail;
    bool has_payload{false};
};

class StratumClient;

class SoloBridge {
public:
    SoloBridge(RpcClient& rpc, const std::string& network,
               const std::optional<std::string>& default_addr,
               const std::optional<double>& fixed_diff)
        : m_rpc(rpc), m_network(network), m_fixed_diff(fixed_diff) {
        if (default_addr.has_value() && !default_addr->empty()) {
            auto s = address_to_script(*default_addr, network);
            if (!s.has_value()) {
                throw std::runtime_error("Invalid default address for network '" + network + "': " + *default_addr);
            }
            m_default_addr = *default_addr;
            m_default_script = std::move(s);
        }
    }

    const std::string& network() const { return m_network; }
    const std::string& default_addr() const { return m_default_addr; }
    const std::optional<std::vector<uint8_t>>& default_script() const { return m_default_script; }

    std::string next_extranonce1() {
        std::lock_guard<std::mutex> lk(m_mutex);
        ++m_extranonce_seq;
        return format_hex_u32(m_extranonce_seq);
    }

    void add_client(std::shared_ptr<StratumClient> c) {
        std::lock_guard<std::mutex> lk(m_mutex);
        m_clients.push_back(std::move(c));
    }

    void remove_client(StratumClient* c) {
        std::lock_guard<std::mutex> lk(m_mutex);
        m_clients.erase(
            std::remove_if(m_clients.begin(), m_clients.end(),
                           [c](const std::shared_ptr<StratumClient>& p) { return p.get() == c; }),
            m_clients.end());
    }

    std::shared_ptr<Job> latest_job() {
        std::lock_guard<std::mutex> lk(m_mutex);
        if (m_job_order.empty()) return nullptr;
        auto it = m_jobs.find(m_job_order.back());
        return (it != m_jobs.end()) ? it->second : nullptr;
    }

    std::pair<std::vector<uint8_t>, std::vector<uint8_t>> coinbase_parts_for_client(
        const Job& job, const std::vector<uint8_t>& miner_script) const {
        std::vector<uint8_t> height_push;
        if (job.has_payload && job.height >= 1 && job.height <= 127) {
            height_push.push_back(0x02);
            append_u16_le(height_push, static_cast<uint16_t>(job.height));
        } else {
            height_push = encode_bip34_height(job.height);
        }
        const size_t tag_len = std::strlen(COINBASE_TAG);
        const uint64_t scriptsig_len = height_push.size() + 1 + tag_len + 8;

        std::vector<uint8_t> coinb1 = job.coinb_prefix;
        encode_varint(coinb1, scriptsig_len);
        append_vec(coinb1, height_push);
        append_u8(coinb1, static_cast<uint8_t>(tag_len + 8));
        append_bytes(coinb1, reinterpret_cast<const uint8_t*>(COINBASE_TAG), tag_len);

        std::vector<uint8_t> coinb2;
        append_u32_le(coinb2, 0xFFFFFFFFU); // nSequence
        encode_varint(coinb2, job.out_count);
        if (job.miner_value > 0) {
            append_u64_le(coinb2, static_cast<uint64_t>(job.miner_value));
            encode_varint(coinb2, miner_script.size());
            append_vec(coinb2, miner_script);
        }
        append_vec(coinb2, job.coinb_suffix_tail);
        return {std::move(coinb1), std::move(coinb2)};
    }

    void send_job_to_client(StratumClient& client, const Job& job, bool clean);

    std::shared_ptr<Job> refresh_template(bool force) {
        UniValue params(UniValue::VARR);
        params.push_back(UniValue(UniValue::VOBJ));
        UniValue gbt;
        try {
            gbt = m_rpc.call("getblocktemplate", params);
        } catch (const std::exception& e) {
            log_line(std::string("[GBT] Error: ") + e.what());
            return nullptr;
        }

        std::string prev = gbt.find_value("previousblockhash").get_str();
        int64_t height = gbt.find_value("height").getInt<int64_t>();
        std::string bits = gbt.find_value("bits").get_str();
        int64_t cbval = gbt.find_value("coinbasevalue").getInt<int64_t>();
        const UniValue& payload_uv = gbt.find_value("coinbase_payload");
        std::string payload_hex = payload_uv.isStr() ? payload_uv.get_str() : "";
        const UniValue& txs_uv = gbt.find_value("transactions");
        size_t tx_count = txs_uv.isArray() ? txs_uv.size() : 0;

        std::string key = prev + "|" + std::to_string(height) + "|" + bits + "|" +
                          std::to_string(cbval) + "|" + payload_hex + "|" + std::to_string(tx_count);

        bool new_prev = false;
        {
            std::lock_guard<std::mutex> lk(m_mutex);
            new_prev = m_last_prevhash.empty() || (prev != m_last_prevhash);
            if (!force && key == m_last_gbt_key) {
                return nullptr;
            }
            m_last_prevhash = prev;
            m_last_gbt_key = key;
        }

        std::shared_ptr<Job> job;
        try {
            job = build_job(gbt);
        } catch (const std::exception& e) {
            log_line(std::string("[JOB] Build error: ") + e.what());
            return nullptr;
        }

        {
            std::ostringstream oss;
            oss << "[JOB " << job->job_id << "] height=" << job->height
                << " bits=" << job->bits_hex
                << " diff=" << std::fixed << std::setprecision(6) << job->block_diff
                << " share_diff=" << job->share_diff
                << " reward=" << std::setprecision(2) << (static_cast<double>(job->miner_value) / 1e8) << " KTXC"
                << " payload=" << (job->has_payload ? "yes" : "no")
                << " txs=" << job->tx_raw_list.size();
            log_line(oss.str());
        }

        std::vector<std::shared_ptr<StratumClient>> clients_copy;
        {
            std::lock_guard<std::mutex> lk(m_mutex);
            clients_copy = m_clients;
        }
        bool clean = new_prev || force;
        for (auto& c : clients_copy) {
            send_job_to_client(*c, *job, clean);
        }
        return job;
    }

    void poll_loop() {
        while (g_running.load()) {
            refresh_template(false);
            for (int i = 0; i < 10 && g_running.load(); ++i) {
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
            }
        }
    }

    // Returns {ok, err_array_or_null}
    std::pair<bool, UniValue> handle_submit(const std::string& extranonce1,
                                            const std::vector<uint8_t>& miner_script,
                                            const UniValue& params) {
        auto make_err = [](int code, const std::string& msg) {
            UniValue e(UniValue::VARR);
            e.push_back(code);
            e.push_back(msg);
            e.push_back(NullUniValue);
            return e;
        };

        if (params.size() < 5 || !params[1].isStr() || !params[2].isStr() ||
            !params[3].isStr() || !params[4].isStr()) {
            return {false, make_err(20, "Malformed submit params")};
        }

        const std::string job_id = params[1].get_str();
        const std::string en2_hex = params[2].get_str();
        const std::string ntime_hex = params[3].get_str();
        const std::string nonce_hex = params[4].get_str();

        std::shared_ptr<Job> job;
        {
            std::lock_guard<std::mutex> lk(m_mutex);
            auto it = m_jobs.find(job_id);
            if (it != m_jobs.end()) job = it->second;
        }
        if (!job) return {false, make_err(21, "Job not found")};

        if (en2_hex.size() != 8 || ntime_hex.size() != 8 || nonce_hex.size() != 8) {
            return {false, make_err(20, "Invalid field length")};
        }

        std::vector<uint8_t> en_bytes, prev_be_bytes;
        if (!parse_hex(extranonce1 + en2_hex, en_bytes) || en_bytes.size() != 8 ||
            !parse_hex(job->prevhash_be, prev_be_bytes) || prev_be_bytes.size() != 32) {
            return {false, make_err(20, "Invalid hex encoding")};
        }

        uint32_t ntime = 0, nonce = 0, bits = 0;
        try {
            ntime = static_cast<uint32_t>(std::stoul(ntime_hex, nullptr, 16));
            nonce = static_cast<uint32_t>(std::stoul(nonce_hex, nullptr, 16));
            bits = static_cast<uint32_t>(std::stoul(job->bits_hex, nullptr, 16));
        } catch (...) {
            return {false, make_err(20, "Invalid integer field")};
        }

        auto [coinb1, coinb2] = coinbase_parts_for_client(*job, miner_script);
        std::vector<uint8_t> coinbase_bin;
        coinbase_bin.reserve(coinb1.size() + en_bytes.size() + coinb2.size());
        append_vec(coinbase_bin, coinb1);
        append_vec(coinbase_bin, en_bytes);
        append_vec(coinbase_bin, coinb2);

        auto merkle_root = compute_merkle_root(coinbase_bin, job->branch_hex);
        auto prev_le = reverse_bytes(prev_be_bytes);

        std::vector<uint8_t> header80;
        header80.reserve(80);
        append_u32_le(header80, job->version);
        append_vec(header80, prev_le);
        append_bytes(header80, merkle_root.data(), 32);
        append_u32_le(header80, ntime);
        append_u32_le(header80, bits);
        append_u32_le(header80, nonce);

        uint8_t pow_hash[32]{};
        if (kotax_ghostrider_hash(header80.data(), header80.size(), pow_hash) != 0) {
            return {false, make_err(20, "GhostRider hash error")};
        }
        uint256 pow_u256;
        std::memcpy(pow_u256.begin(), pow_hash, 32);
        arith_uint256 pow_int = UintToArith256(pow_u256);

        if (pow_int <= job->block_target) {
            std::vector<uint8_t> full_block;
            full_block.reserve(header80.size() + coinbase_bin.size() + 64);
            append_vec(full_block, header80);
            encode_varint(full_block, 1 + job->tx_raw_list.size());
            append_vec(full_block, coinbase_bin);
            for (const auto& tx : job->tx_raw_list) {
                append_vec(full_block, tx);
            }

            UniValue sb_params(UniValue::VARR);
            sb_params.push_back(to_hex(full_block));
            UniValue res;
            try {
                res = m_rpc.call("submitblock", sb_params);
            } catch (const std::exception& e) {
                log_line("[BLOCK] submitblock RPC error height=" + std::to_string(job->height) + ": " + e.what());
                return {false, make_err(20, std::string("submitblock error: ") + e.what())};
            }
            if (res.isNull()) {
                uint64_t total = 0;
                {
                    std::lock_guard<std::mutex> lk(m_mutex);
                    total = ++m_blocks_found;
                }
                auto blk_hash = sha256d(header80);
                std::vector<uint8_t> bh_be(blk_hash.rbegin(), blk_hash.rend());
                std::vector<uint8_t> ph_be(pow_hash, pow_hash + 32);
                std::reverse(ph_be.begin(), ph_be.end());
                log_line("[BLOCK ACCEPTED #" + std::to_string(total) + "] height=" +
                         std::to_string(job->height) + " hash=" + to_hex(bh_be) +
                         " pow=" + to_hex(ph_be));
                std::thread([this]() { refresh_template(true); }).detach();
                return {true, NullUniValue};
            } else {
                std::string reason = res.isStr() ? res.get_str() : res.write();
                log_line("[BLOCK REJECTED] height=" + std::to_string(job->height) + " reason=" + reason);
                return {false, make_err(20, "Block rejected: " + reason)};
            }
        }

        if (pow_int <= job->share_target) {
            return {true, NullUniValue};
        }

        return {false, make_err(23, "Low difficulty share")};
    }

private:
    RpcClient& m_rpc;
    std::string m_network;
    std::string m_default_addr;
    std::optional<std::vector<uint8_t>> m_default_script;
    std::optional<double> m_fixed_diff;

    std::mutex m_mutex;
    std::vector<std::shared_ptr<StratumClient>> m_clients;
    uint64_t m_job_counter{0};
    std::deque<std::string> m_job_order;
    std::map<std::string, std::shared_ptr<Job>> m_jobs;
    std::string m_last_prevhash;
    std::string m_last_gbt_key;
    uint32_t m_extranonce_seq{0};
    uint64_t m_blocks_found{0};

    std::shared_ptr<Job> build_job(const UniValue& gbt) {
        auto job = std::make_shared<Job>();

        std::vector<std::array<uint8_t, 32>> tx_hashes_le;
        const UniValue& txs = gbt.find_value("transactions");
        if (txs.isArray()) {
            for (size_t i = 0; i < txs.size(); ++i) {
                const UniValue& tx = txs[i];
                const UniValue& txid_uv = tx.find_value("txid");
                std::string h_hex = txid_uv.isStr() ? txid_uv.get_str() : tx.find_value("hash").get_str();
                std::vector<uint8_t> h_be;
                if (!parse_hex(h_hex, h_be) || h_be.size() != 32) {
                    throw std::runtime_error("Invalid tx hash in GBT");
                }
                std::array<uint8_t, 32> h_le{};
                for (size_t j = 0; j < 32; ++j) h_le[j] = h_be[31 - j];
                tx_hashes_le.push_back(h_le);

                std::vector<uint8_t> raw;
                if (!parse_hex(tx.find_value("data").get_str(), raw)) {
                    throw std::runtime_error("Invalid tx data in GBT");
                }
                job->tx_raw_list.push_back(std::move(raw));
            }
        }
        job->branch_hex = build_merkle_branch(tx_hashes_le);

        const UniValue& payload_uv = gbt.find_value("coinbase_payload");
        std::string payload_hex = payload_uv.isStr() ? payload_uv.get_str() : "";
        std::vector<uint8_t> coinbase_payload;
        if (!payload_hex.empty() && !parse_hex(payload_hex, coinbase_payload)) {
            throw std::runtime_error("Invalid coinbase_payload hex in GBT");
        }
        job->has_payload = !coinbase_payload.empty();

        // DIP4 special coinbase: ver=3, type=5
        if (job->has_payload) {
            append_u16_le(job->coinb_prefix, 3);
            append_u16_le(job->coinb_prefix, 5);
        } else {
            append_u16_le(job->coinb_prefix, 1);
            append_u16_le(job->coinb_prefix, 0);
        }
        append_u8(job->coinb_prefix, 0x01); // vin count
        job->coinb_prefix.insert(job->coinb_prefix.end(), 32, 0x00); // prevout hash
        append_u32_le(job->coinb_prefix, 0xFFFFFFFFU); // prevout index

        std::vector<std::pair<int64_t, std::vector<uint8_t>>> extra_outputs;
        int64_t extra_total = 0;
        auto collect_outputs = [&](const char* key) {
            const UniValue& arr = gbt.find_value(key);
            if (!arr.isArray()) return;
            for (size_t i = 0; i < arr.size(); ++i) {
                const UniValue& item = arr[i];
                if (!item.isObject()) continue;
                int64_t amt = item.find_value("amount").getInt<int64_t>();
                if (amt <= 0) continue;
                std::vector<uint8_t> scr;
                if (!parse_hex(item.find_value("script").get_str(), scr)) {
                    throw std::runtime_error(std::string("Invalid output script in ") + key);
                }
                extra_outputs.emplace_back(amt, std::move(scr));
                extra_total += amt;
            }
        };
        collect_outputs("masternode");
        collect_outputs("superblock");

        int64_t cb_value = gbt.find_value("coinbasevalue").getInt<int64_t>();
        job->miner_value = cb_value - extra_total;
        if (job->miner_value < 0) {
            throw std::runtime_error("Negative miner reward: coinbasevalue=" +
                                     std::to_string(cb_value) + " extra=" + std::to_string(extra_total));
        }
        job->out_count = (job->miner_value > 0 ? 1ULL : 0ULL) + extra_outputs.size();

        for (const auto& [amt, scr] : extra_outputs) {
            append_u64_le(job->coinb_suffix_tail, static_cast<uint64_t>(amt));
            encode_varint(job->coinb_suffix_tail, scr.size());
            append_vec(job->coinb_suffix_tail, scr);
        }
        append_u32_le(job->coinb_suffix_tail, 0); // locktime
        if (job->has_payload) {
            encode_varint(job->coinb_suffix_tail, coinbase_payload.size());
            append_vec(job->coinb_suffix_tail, coinbase_payload);
        }

        job->height = gbt.find_value("height").getInt<int64_t>();
        job->version = static_cast<uint32_t>(gbt.find_value("version").getInt<int64_t>());
        job->version_hex = format_hex_u32(job->version);
        job->prevhash_be = gbt.find_value("previousblockhash").get_str();
        job->prevhash_stratum = reverse_prevhash_stratum(job->prevhash_be);
        job->bits_hex = gbt.find_value("bits").get_str();
        job->curtime = static_cast<uint32_t>(gbt.find_value("curtime").getInt<int64_t>());
        job->ntime_hex = format_hex_u32(job->curtime);

        job->block_target = bits_to_target(job->bits_hex);
        const double diff1_d = ghostrider_diff1().getdouble();
        const double block_t_d = job->block_target.getdouble();
        job->block_diff = (block_t_d > 0.0) ? (diff1_d / block_t_d) : 1.0;

        if (m_fixed_diff.has_value()) {
            job->share_diff = std::min(*m_fixed_diff, job->block_diff);
        } else {
            double sd = std::max(job->block_diff * 0.5, 0.0001);
            sd = std::min(sd, 0.05);
            sd = std::min(sd, job->block_diff);
            job->share_diff = sd;
        }
        if (job->share_diff >= job->block_diff) {
            job->share_target = job->block_target;
        } else {
            job->share_target = double_to_arith256(diff1_d / job->share_diff);
        }

        std::lock_guard<std::mutex> lk(m_mutex);
        ++m_job_counter;
        std::ostringstream idss;
        idss << std::hex << m_job_counter;
        job->job_id = idss.str();
        m_jobs[job->job_id] = job;
        m_job_order.push_back(job->job_id);
        while (m_job_order.size() > 20) {
            m_jobs.erase(m_job_order.front());
            m_job_order.pop_front();
        }
        return job;
    }
};

class StratumClient : public std::enable_shared_from_this<StratumClient> {
public:
    StratumClient(socket_t sock, const std::string& peer, SoloBridge& bridge)
        : m_sock(sock), m_peer(peer), m_bridge(bridge), m_extranonce1(bridge.next_extranonce1()) {
        if (bridge.default_script().has_value()) {
            m_miner_script = *bridge.default_script();
            m_has_script = true;
        }
    }

    ~StratumClient() {
        if (m_sock != INVALID_SOCK) {
            close_socket(m_sock);
            m_sock = INVALID_SOCK;
        }
    }

    bool is_authorized() const { return m_authorized.load(); }
    bool has_script() const { return m_has_script; }

    void send_json(const UniValue& obj) {
        std::string line = obj.write() + "\n";
        std::lock_guard<std::mutex> lk(m_send_mutex);
        if (m_sock != INVALID_SOCK) {
            send_all(m_sock, line.data(), line.size());
        }
    }

    void run() {
        log_line("[CONN] Client connected: " + m_peer + " (en1=" + m_extranonce1 + ")");
        set_socket_timeout_ms(m_sock, 1000);
        std::string buf;
        char chunk[4096];
        try {
            while (g_running.load()) {
#ifdef _WIN32
                int n = recv(m_sock, chunk, static_cast<int>(sizeof(chunk)), 0);
                if (n < 0) {
                    int werr = WSAGetLastError();
                    if (werr == WSAETIMEDOUT) continue;
                    break;
                }
#else
                ssize_t n = recv(m_sock, chunk, sizeof(chunk), 0);
                if (n < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) continue;
                    break;
                }
#endif
                if (n == 0) break;
                buf.append(chunk, static_cast<size_t>(n));
                size_t nl = std::string::npos;
                while ((nl = buf.find('\n')) != std::string::npos) {
                    std::string line = trim(buf.substr(0, nl));
                    buf.erase(0, nl + 1);
                    if (line.empty()) continue;
                    UniValue msg;
                    if (!msg.read(line) || !msg.isObject()) continue;
                    handle_msg(msg);
                }
            }
        } catch (const std::exception& e) {
            log_line("[CONN] Error " + m_peer + ": " + e.what());
        }
        m_bridge.remove_client(this);
        {
            std::lock_guard<std::mutex> lk(m_send_mutex);
            if (m_sock != INVALID_SOCK) {
                close_socket(m_sock);
                m_sock = INVALID_SOCK;
            }
        }
        log_line("[CONN] Client disconnected: " + m_peer);
    }

    std::vector<uint8_t> miner_script() {
        std::lock_guard<std::mutex> lk(m_state_mutex);
        return m_miner_script;
    }

private:
    socket_t m_sock;
    std::string m_peer;
    SoloBridge& m_bridge;
    std::string m_extranonce1;
    std::atomic<bool> m_authorized{false};
    std::mutex m_state_mutex;
    std::vector<uint8_t> m_miner_script;
    bool m_has_script{false};
    std::string m_worker_name;
    std::mutex m_send_mutex;

    void handle_msg(const UniValue& msg) {
        const UniValue& id_uv = msg.find_value("id");
        const UniValue& method_uv = msg.find_value("method");
        std::string method = method_uv.isStr() ? method_uv.get_str() : "";
        const UniValue& params_uv = msg.find_value("params");
        UniValue params = params_uv.isArray() ? params_uv : UniValue(UniValue::VARR);

        if (method == "mining.subscribe") {
            UniValue sub1(UniValue::VARR);
            sub1.push_back("mining.set_difficulty");
            sub1.push_back("kotax1");
            UniValue sub2(UniValue::VARR);
            sub2.push_back("mining.notify");
            sub2.push_back("kotax1");
            UniValue subs(UniValue::VARR);
            subs.push_back(sub1);
            subs.push_back(sub2);
            UniValue result(UniValue::VARR);
            result.push_back(subs);
            result.push_back(m_extranonce1);
            result.push_back(4);
            UniValue resp(UniValue::VOBJ);
            resp.pushKV("id", id_uv);
            resp.pushKV("result", result);
            resp.pushKV("error", NullUniValue);
            send_json(resp);
        } else if (method == "mining.authorize") {
            std::string raw_user = (params.size() > 0 && params[0].isStr()) ? params[0].get_str() : "";
            size_t dot = raw_user.find('.');
            std::string addr_part = trim(dot == std::string::npos ? raw_user : raw_user.substr(0, dot));
            auto script = address_to_script(addr_part, m_bridge.network());
            std::string chosen_addr;
            if (script.has_value()) {
                std::lock_guard<std::mutex> lk(m_state_mutex);
                m_miner_script = std::move(*script);
                m_has_script = true;
                m_worker_name = raw_user;
                chosen_addr = addr_part;
            } else if (m_bridge.default_script().has_value()) {
                std::lock_guard<std::mutex> lk(m_state_mutex);
                m_miner_script = *m_bridge.default_script();
                m_has_script = true;
                m_worker_name = raw_user;
                chosen_addr = m_bridge.default_addr();
            } else {
                UniValue err(UniValue::VARR);
                err.push_back(24);
                err.push_back("Invalid payout address for " + m_bridge.network() + ": " + addr_part);
                err.push_back(NullUniValue);
                UniValue resp(UniValue::VOBJ);
                resp.pushKV("id", id_uv);
                resp.pushKV("result", false);
                resp.pushKV("error", err);
                send_json(resp);
                return;
            }
            m_authorized.store(true);
            log_line("[AUTH] Authorized " + raw_user + " (addr=" + chosen_addr + ")");
            UniValue resp(UniValue::VOBJ);
            resp.pushKV("id", id_uv);
            resp.pushKV("result", true);
            resp.pushKV("error", NullUniValue);
            send_json(resp);

            auto job = m_bridge.latest_job();
            if (!job) job = m_bridge.refresh_template(true);
            if (job) m_bridge.send_job_to_client(*this, *job, true);
        } else if (method == "mining.submit") {
            if (!m_authorized.load()) {
                UniValue err(UniValue::VARR);
                err.push_back(24);
                err.push_back("Unauthorized");
                err.push_back(NullUniValue);
                UniValue resp(UniValue::VOBJ);
                resp.pushKV("id", id_uv);
                resp.pushKV("result", false);
                resp.pushKV("error", err);
                send_json(resp);
                return;
            }
            auto script = miner_script();
            auto [ok, err] = m_bridge.handle_submit(m_extranonce1, script, params);
            UniValue resp(UniValue::VOBJ);
            resp.pushKV("id", id_uv);
            resp.pushKV("result", ok);
            resp.pushKV("error", err);
            send_json(resp);
        } else if (method == "mining.extranonce.subscribe") {
            UniValue err(UniValue::VARR);
            err.push_back(20);
            err.push_back("Not supported");
            err.push_back(NullUniValue);
            UniValue resp(UniValue::VOBJ);
            resp.pushKV("id", id_uv);
            resp.pushKV("result", false);
            resp.pushKV("error", err);
            send_json(resp);
        } else {
            UniValue err(UniValue::VARR);
            err.push_back(20);
            err.push_back("Unknown method " + method);
            err.push_back(NullUniValue);
            UniValue resp(UniValue::VOBJ);
            resp.pushKV("id", id_uv);
            resp.pushKV("result", NullUniValue);
            resp.pushKV("error", err);
            send_json(resp);
        }
    }
};

void SoloBridge::send_job_to_client(StratumClient& client, const Job& job, bool clean) {
    if (!client.is_authorized() || !client.has_script()) return;
    auto script = client.miner_script();
    auto [coinb1, coinb2] = coinbase_parts_for_client(job, script);

    {
        UniValue p(UniValue::VARR);
        p.push_back(job.share_diff);
        UniValue msg(UniValue::VOBJ);
        msg.pushKV("id", NullUniValue);
        msg.pushKV("method", "mining.set_difficulty");
        msg.pushKV("params", p);
        client.send_json(msg);
    }
    {
        UniValue branches(UniValue::VARR);
        for (const auto& b : job.branch_hex) branches.push_back(b);

        UniValue p(UniValue::VARR);
        p.push_back(job.job_id);
        p.push_back(job.prevhash_stratum);
        p.push_back(to_hex(coinb1));
        p.push_back(to_hex(coinb2));
        p.push_back(branches);
        p.push_back(job.version_hex);
        p.push_back(job.bits_hex);
        p.push_back(job.ntime_hex);
        p.push_back(clean);

        UniValue msg(UniValue::VOBJ);
        msg.pushKV("id", NullUniValue);
        msg.pushKV("method", "mining.notify");
        msg.pushKV("params", p);
        client.send_json(msg);
    }
}

int run_self_test() {
    std::vector<uint8_t> merkle_be;
    if (!parse_hex(GENESIS_TEST_MERKLE_BE, merkle_be) || merkle_be.size() != 32) {
        std::cerr << "Self-test internal error" << std::endl;
        return 1;
    }
    std::vector<uint8_t> hdr;
    hdr.reserve(80);
    append_u32_le(hdr, 1);
    hdr.insert(hdr.end(), 32, 0x00);
    auto merkle_le = reverse_bytes(merkle_be);
    append_vec(hdr, merkle_le);
    append_u32_le(hdr, 1797740000U);
    append_u32_le(hdr, 0x1f00ffffU);
    append_u32_le(hdr, 18917U);

    uint8_t out[32]{};
    if (kotax_ghostrider_hash(hdr.data(), hdr.size(), out) != 0) {
        std::cerr << "Self-test GhostRider call failed" << std::endl;
        return 1;
    }
    std::vector<uint8_t> got_be(out, out + 32);
    std::reverse(got_be.begin(), got_be.end());
    std::string got_hex = to_hex(got_be);
    std::cout << "GOT: " << got_hex << "\nEXP: " << GENESIS_TEST_EXPECTED_POW_BE << std::endl;
    if (got_hex != GENESIS_TEST_EXPECTED_POW_BE) {
        std::cerr << "SELF_TEST_FAILED" << std::endl;
        return 1;
    }
    std::cout << "SELF_TEST_OK" << std::endl;
    return 0;
}

void print_help(const char* prog) {
    std::cout
        << "KotaX Core DIP4 Stratum v1 Solo Mining Bridge v" << BRIDGE_VERSION << "\n\n"
        << "Usage: " << prog << " [options]\n\n"
        << "Options:\n"
        << "  --network <main|testnet|regtest>  Network type (default: main)\n"
        << "  --datadir <path>                  Node data directory for .cookie auth\n"
        << "  --rpc-url <url>                   Node JSON-RPC URL (default: http://127.0.0.1:<port>)\n"
        << "  --rpc-user <user>                 RPC username (overrides .cookie)\n"
        << "  --rpc-pass <pass>                 RPC password (overrides .cookie)\n"
        << "  --host <ip>                       Stratum listen host (default: 0.0.0.0)\n"
        << "  --port <port>                     Stratum listen port (default: 3333)\n"
        << "  --address <addr>                  Fallback payout address (optional)\n"
        << "  --diff <float>                    Fixed share difficulty (GhostRider scale)\n"
        << "  --self-test                       Verify built-in GhostRider hash against Mainnet genesis\n"
        << "  -v, --version                     Show version and exit\n"
        << "  -h, --help                        Show this help and exit\n";
}

std::string peer_string(const struct sockaddr_storage& ss) {
    char ip[INET6_ADDRSTRLEN]{};
    uint16_t port = 0;
    if (ss.ss_family == AF_INET) {
        const auto* a = reinterpret_cast<const struct sockaddr_in*>(&ss);
        inet_ntop(AF_INET, &a->sin_addr, ip, sizeof(ip));
        port = ntohs(a->sin_port);
    } else if (ss.ss_family == AF_INET6) {
        const auto* a = reinterpret_cast<const struct sockaddr_in6*>(&ss);
        inet_ntop(AF_INET6, &a->sin6_addr, ip, sizeof(ip));
        port = ntohs(a->sin6_port);
    } else {
        return "unknown";
    }
    return std::string(ip) + ":" + std::to_string(port);
}

} // namespace

int main(int argc, char* argv[]) {
    std::string network = "main";
    std::string datadir = default_datadir();
    std::string rpc_url;
    std::optional<std::string> rpc_user;
    std::optional<std::string> rpc_pass;
    std::string host = "0.0.0.0";
    int port = 3333;
    std::optional<std::string> address;
    std::optional<double> fixed_diff;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        auto need_val = [&](const char* name) -> std::string {
            if (i + 1 >= argc) {
                std::cerr << "Missing value for " << name << std::endl;
                std::exit(2);
            }
            return std::string(argv[++i]);
        };
        if (arg == "-h" || arg == "--help") {
            print_help(argv[0]);
            return 0;
        } else if (arg == "-v" || arg == "--version") {
            std::cout << "kotax-solo-bridge " << BRIDGE_VERSION << std::endl;
            return 0;
        } else if (arg == "--self-test") {
            return run_self_test();
        } else if (arg == "--network") {
            network = need_val("--network");
        } else if (arg == "--datadir") {
            datadir = need_val("--datadir");
        } else if (arg == "--rpc-url") {
            rpc_url = need_val("--rpc-url");
        } else if (arg == "--rpc-user") {
            rpc_user = need_val("--rpc-user");
        } else if (arg == "--rpc-pass") {
            rpc_pass = need_val("--rpc-pass");
        } else if (arg == "--host") {
            host = need_val("--host");
        } else if (arg == "--port") {
            port = std::stoi(need_val("--port"));
        } else if (arg == "--address") {
            address = need_val("--address");
        } else if (arg == "--diff") {
            fixed_diff = std::stod(need_val("--diff"));
        } else {
            std::cerr << "Unknown option: " << arg << std::endl;
            print_help(argv[0]);
            return 2;
        }
    }

    if (network != "main" && network != "testnet" && network != "regtest") {
        std::cerr << "Invalid --network: " << network << " (expected main, testnet, or regtest)" << std::endl;
        return 2;
    }

#ifdef _WIN32
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        std::cerr << "WSAStartup failed" << std::endl;
        return 1;
    }
    SetConsoleCtrlHandler(win_ctrl_handler, TRUE);
#else
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, posix_sig_handler);
    signal(SIGTERM, posix_sig_handler);
#endif

    if (rpc_url.empty()) {
        rpc_url = "http://127.0.0.1:" + std::to_string(default_rpc_port(network));
    }
    std::string sub = cookie_subdir(network);
    std::string cookie_path = sub.empty() ? join_path(datadir, ".cookie") : join_path(join_path(datadir, sub), ".cookie");

    try {
        RpcClient rpc(rpc_url, rpc_user, rpc_pass, cookie_path);
        SoloBridge bridge(rpc, network, address, fixed_diff);

        log_line("=== KotaX Core Stratum Solo Bridge v" + std::string(BRIDGE_VERSION) + " (Native) ===");
        log_line("Network : " + network);
        log_line("RPC URL : " + rpc_url);
        log_line("Listen  : stratum+tcp://" + host + ":" + std::to_string(port));
        if (!rpc_user.has_value()) {
            log_line("Cookie  : " + cookie_path);
        }

        bridge.refresh_template(true);
        std::thread poller([&bridge]() { bridge.poll_loop(); });

        struct addrinfo hints{};
        hints.ai_family = AF_INET;
        hints.ai_socktype = SOCK_STREAM;
        hints.ai_flags = AI_PASSIVE;
        struct addrinfo* res = nullptr;
        std::string port_str = std::to_string(port);
        if (getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res) != 0) {
            throw std::runtime_error("Failed to resolve listen host: " + host);
        }

        socket_t srv = INVALID_SOCK;
        for (struct addrinfo* p = res; p != nullptr; p = p->ai_next) {
            srv = socket(p->ai_family, p->ai_socktype, p->ai_protocol);
            if (srv == INVALID_SOCK) continue;
            int yes = 1;
            setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&yes), sizeof(yes));
            if (bind(srv, p->ai_addr, static_cast<int>(p->ai_addrlen)) == 0) break;
            close_socket(srv);
            srv = INVALID_SOCK;
        }
        freeaddrinfo(res);
        if (srv == INVALID_SOCK) {
            g_running.store(false);
            poller.join();
            throw std::runtime_error("Failed to bind stratum socket on " + host + ":" + port_str);
        }
        if (listen(srv, 32) != 0) {
            close_socket(srv);
            g_running.store(false);
            poller.join();
            throw std::runtime_error("listen() failed");
        }

        while (g_running.load()) {
            fd_set rfds;
            FD_ZERO(&rfds);
            FD_SET(srv, &rfds);
            struct timeval tv;
            tv.tv_sec = 1;
            tv.tv_usec = 0;
            int sel = select(static_cast<int>(srv + 1), &rfds, nullptr, nullptr, &tv);
            if (sel <= 0) continue;

            struct sockaddr_storage ss{};
            socklen_t slen = sizeof(ss);
            socket_t conn = accept(srv, reinterpret_cast<struct sockaddr*>(&ss), &slen);
            if (conn == INVALID_SOCK) continue;

            auto client = std::make_shared<StratumClient>(conn, peer_string(ss), bridge);
            bridge.add_client(client);
            std::thread([client]() { client->run(); }).detach();
        }

        log_line("\nShutting down...");
        close_socket(srv);
        if (poller.joinable()) poller.join();
    } catch (const std::exception& e) {
        std::cerr << "Fatal: " << e.what() << std::endl;
#ifdef _WIN32
        WSACleanup();
#endif
        return 1;
    }

#ifdef _WIN32
    WSACleanup();
#endif
    return 0;
}
