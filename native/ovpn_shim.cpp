// C++ shim that subclasses the OpenVPN3 core ClientAPI and exposes the C ABI
// declared in ovpn_ffi.h. Mirrors the structure of test/ovpncli/cli.cpp but
// routes events/logs to C callbacks instead of stdout.

#include "ovpncli.hpp"

#include <cstdlib>
#include <cstring>
#include <exception>
#include <memory>
#include <sstream>
#include <string>

#ifdef USE_TUN_BUILDER
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <json/json.h>

#include <openvpn/log/logsimple.hpp>
#include <openvpn/common/clamp_typerange.hpp>
#include <openvpn/common/jsonhelper.hpp>
#include <openvpn/common/xmitfd.hpp>
#include <openvpn/tun/tunmtu.hpp>

namespace openvpn::json {
using openvpn::numeric_util::clamp_notify;
}

#include <openvpn/tun/builder/capture.hpp>
#endif

#include "ovpn_ffi.h"

using namespace openvpn::ClientAPI;

namespace {

char *dup_cstr(const std::string &s)
{
    char *p = static_cast<char *>(std::malloc(s.size() + 1));
    if (p)
        std::memcpy(p, s.c_str(), s.size() + 1);
    return p;
}

#ifdef USE_TUN_BUILDER
constexpr const char *HELPER_SOCKET = "/var/run/xmu_secure_link_agent.sock";

void socket_write_all(const int fd, const std::string &data)
{
    const char *ptr = data.data();
    size_t left = data.size();
    while (left)
    {
        const ssize_t n = ::send(fd, ptr, left, MSG_NOSIGNAL);
        if (n <= 0)
            throw std::runtime_error(std::string("network helper write failed: ") + std::strerror(errno));
        ptr += n;
        left -= static_cast<size_t>(n);
    }
}

std::string socket_read_exact(const int fd, const size_t size)
{
    std::string out(size, '\0');
    size_t done = 0;
    while (done < size)
    {
        const ssize_t n = ::recv(fd, out.data() + done, size - done, 0);
        if (n <= 0)
            throw std::runtime_error("network helper closed the connection");
        done += static_cast<size_t>(n);
    }
    return out;
}

std::string json_text(const Json::Value &value)
{
    Json::StreamWriterBuilder builder;
    builder["indentation"] = "";
    return Json::writeString(builder, value);
}

int helper_connect()
{
    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        throw std::runtime_error(std::string("socket(): ") + std::strerror(errno));

    sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (std::strlen(HELPER_SOCKET) >= sizeof(addr.sun_path))
    {
        ::close(fd);
        throw std::runtime_error("network helper socket path is too long");
    }
    std::strcpy(addr.sun_path, HELPER_SOCKET);
    if (::connect(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0)
    {
        const std::string error = std::strerror(errno);
        ::close(fd);
        throw std::runtime_error("cannot connect to network helper: " + error);
    }
    return fd;
}

Json::Value helper_exchange(const char *method,
                            const char *path,
                            const std::string &body,
                            int *open_socket = nullptr)
{
    const int fd = helper_connect();
    try
    {
        std::ostringstream req;
        req << method << ' ' << path << " HTTP/1.1\r\n"
            << "Host: localhost\r\n"
            << "Content-Type: application/json\r\n"
            << "Content-Length: " << body.size() << "\r\n"
            << "Connection: keep-alive\r\n\r\n"
            << body;
        socket_write_all(fd, req.str());

        std::string headers;
        headers.reserve(512);
        while (headers.size() < 65536)
        {
            headers += socket_read_exact(fd, 1);
            if (headers.size() >= 4 && headers.compare(headers.size() - 4, 4, "\r\n\r\n") == 0)
                break;
        }
        const size_t split = headers.find("\r\n\r\n");
        if (split == std::string::npos)
            throw std::runtime_error("network helper returned malformed HTTP headers");

        const int status = std::stoi(headers.substr(headers.find(' ') + 1, 3));
        size_t content_length = 0;
        {
            std::istringstream hs(headers.substr(0, split));
            std::string line;
            while (std::getline(hs, line))
            {
                if (!line.empty() && line.back() == '\r')
                    line.pop_back();
                const size_t colon = line.find(':');
                if (colon != std::string::npos
                    && line.substr(0, colon) == "Content-Length")
                    content_length = static_cast<size_t>(std::stoul(line.substr(colon + 1)));
            }
        }
        std::string response_body;
        if (content_length)
            response_body = socket_read_exact(fd, content_length);
        if (status != 200)
            throw std::runtime_error("network helper HTTP " + std::to_string(status)
                                     + ": " + response_body);
        Json::Value result = response_body.empty()
                                 ? Json::Value(Json::objectValue)
                                 : openvpn::json::parse(response_body);
        if (open_socket)
            *open_socket = fd;
        else
            ::close(fd);
        return result;
    }
    catch (...)
    {
        if (!open_socket)
            ::close(fd);
        else if (*open_socket != fd)
            ::close(fd);
        throw;
    }
}

int helper_tun_setup(const openvpn::TunBuilderCapture &capture)
{
    Json::Value request(Json::objectValue);
    request["tun"] = capture.to_json();
    Json::Value config(Json::objectValue);
    config["iface_name"] = "";
    // TunBuilderCapture serializes layer as an integer, while the Linux
    // TunBuilderSetup::Config schema expects the symbolic string.
    config["layer"] = capture.layer.str();
    config["dev_name"] = "";
    config["txqueuelen"] = 0;
    config["dco"] = false;
    request["config"] = config;

    int helper = -1;
    helper_exchange("POST", "/tun-setup", json_text(request), &helper);
    try
    {
        openvpn::XmitFD::xmit_fd(helper, -1, "t", 5000);
        std::string tag;
        const int tun_fd = openvpn::XmitFD::recv_fd(helper, tag, 256, 5000);
        ::close(helper);
        if (tag != "T" || tun_fd < 0)
            throw std::runtime_error("network helper returned an invalid TUN fd");
        return tun_fd;
    }
    catch (...)
    {
        ::close(helper);
        throw;
    }
}

void helper_destroy()
{
    try
    {
        helper_exchange("GET", "/tun-destroy", "");
    }
    catch (...)
    {
    }
}
#endif

// Subclass of the abstract OpenVPN3 client. Only the pure-virtual hooks are
// overridden. On Linux, tun setup is delegated to the privileged helper.
class FfiClient : public OpenVPNClient
{
  public:
    FfiClient(void *user, ovpn_log_cb log_cb, ovpn_event_cb event_cb)
        : user_(user), log_cb_(log_cb), event_cb_(event_cb)
    {
    }

    void event(const Event &ev) override
    {
        if (event_cb_)
            event_cb_(user_, ev.error ? 1 : 0, ev.fatal ? 1 : 0, ev.name.c_str(), ev.info.c_str());
    }

    void acc_event(const AppCustomControlMessageEvent &) override
    {
    }

    void log(const LogInfo &li) override
    {
        if (log_cb_)
            log_cb_(user_, li.text.c_str());
    }

    void external_pki_cert_request(ExternalPKICertRequest &req) override
    {
        req.error = true;
        req.errorText = "external PKI is not supported by this client";
    }

    void external_pki_sign_request(ExternalPKISignRequest &req) override
    {
        req.error = true;
        req.errorText = "external PKI is not supported by this client";
    }

    bool pause_on_connection_timeout() override
    {
        return false;
    }

#ifdef USE_TUN_BUILDER
    bool tun_builder_new() override
    {
        tbc.reset(new openvpn::TunBuilderCapture);
        return true;
    }

    bool tun_builder_set_layer(int layer) override
    {
        return capture().tun_builder_set_layer(layer);
    }

    bool tun_builder_set_remote_address(const std::string &address, bool ipv6) override
    {
        return capture().tun_builder_set_remote_address(address, ipv6);
    }

    bool tun_builder_add_address(const std::string &address,
                                 int prefix_length,
                                 const std::string &gateway,
                                 bool ipv6,
                                 bool net30) override
    {
        return capture().tun_builder_add_address(address, prefix_length, gateway, ipv6, net30);
    }

    bool tun_builder_set_route_metric_default(int metric) override
    {
        return capture().tun_builder_set_route_metric_default(metric);
    }

    bool tun_builder_reroute_gw(bool ipv4, bool ipv6, unsigned int flags) override
    {
        return capture().tun_builder_reroute_gw(ipv4, ipv6, flags);
    }

    bool tun_builder_add_route(const std::string &address,
                               int prefix_length,
                               int metric,
                               bool ipv6) override
    {
        return capture().tun_builder_add_route(address, prefix_length, metric, ipv6);
    }

    bool tun_builder_exclude_route(const std::string &address,
                                   int prefix_length,
                                   int metric,
                                   bool ipv6) override
    {
        return capture().tun_builder_exclude_route(address, prefix_length, metric, ipv6);
    }

    bool tun_builder_set_dns_options(const openvpn::DnsOptions &dns) override
    {
        return capture().tun_builder_set_dns_options(dns);
    }

    bool tun_builder_set_mtu(int mtu) override
    {
        return capture().tun_builder_set_mtu(mtu);
    }

    bool tun_builder_set_session_name(const std::string &name) override
    {
        return capture().tun_builder_set_session_name(name);
    }

    bool tun_builder_add_proxy_bypass(const std::string &host) override
    {
        return capture().tun_builder_add_proxy_bypass(host);
    }

    bool tun_builder_set_proxy_auto_config_url(const std::string &url) override
    {
        return capture().tun_builder_set_proxy_auto_config_url(url);
    }

    bool tun_builder_set_proxy_http(const std::string &host, int port) override
    {
        return capture().tun_builder_set_proxy_http(host, port);
    }

    bool tun_builder_set_proxy_https(const std::string &host, int port) override
    {
        return capture().tun_builder_set_proxy_https(host, port);
    }

    bool tun_builder_add_wins_server(const std::string &address) override
    {
        return capture().tun_builder_add_wins_server(address);
    }

    bool tun_builder_set_allow_family(int af, bool allow) override
    {
        return capture().tun_builder_set_allow_family(af, allow);
    }

    bool tun_builder_set_allow_local_dns(bool allow) override
    {
        return capture().tun_builder_set_allow_local_dns(allow);
    }

    int tun_builder_establish() override
    {
        return helper_tun_setup(capture());
    }

    bool tun_builder_persist() override
    {
        return false;
    }

    void tun_builder_teardown(bool) override
    {
        helper_destroy();
    }

    bool socket_protect(openvpn_io::detail::socket_type,
                        std::string host,
                        bool ipv6) override
    {
        try
        {
            Json::Value request(Json::objectValue);
            request["host"] = host;
            request["ipv6"] = ipv6;
            helper_exchange("POST", "/add-bypass-route", json_text(request));
        }
        catch (const std::exception &e)
        {
            OPENVPN_LOG("network helper bypass route request failed: " << e.what());
        }
        return true;
    }
#endif

  private:
#ifdef USE_TUN_BUILDER
    openvpn::TunBuilderCapture &capture()
    {
        if (!tbc)
            tbc.reset(new openvpn::TunBuilderCapture);
        return *tbc;
    }
#endif

    void *user_;
    ovpn_log_cb log_cb_;
    ovpn_event_cb event_cb_;
#ifdef USE_TUN_BUILDER
    std::unique_ptr<openvpn::TunBuilderCapture> tbc;
#endif
};

} // namespace

// Holds the client plus an OpenVPNClientHelper, whose lifetime keeps the core
// InitProcess (crypto/process init) alive for as long as the client exists.
struct ovpn_client
{
    OpenVPNClientHelper helper;
    FfiClient client;

    ovpn_client(void *user, ovpn_log_cb log_cb, ovpn_event_cb event_cb)
        : client(user, log_cb, event_cb)
    {
    }
};

extern "C" {

ovpn_client *ovpn_client_new(void *user, ovpn_log_cb log_cb, ovpn_event_cb event_cb)
{
    try
    {
        return new ovpn_client(user, log_cb, event_cb);
    }
    catch (...)
    {
        return nullptr;
    }
}

void ovpn_client_free(ovpn_client *client)
{
    delete client;
}

int ovpn_client_prepare(ovpn_client *client,
                        const char *profile,
                        const char *username,
                        const char *password,
                        const char *const *peer_keys,
                        const char *const *peer_vals,
                        int peer_count,
                        char **msg_out)
{
    if (msg_out)
        *msg_out = nullptr;
    if (!client)
        return 1;
    try
    {
        Config config;
        config.content = profile ? profile : "";
        config.guiVersion = "xmu_secure_link 0.1";
        config.info = true;
        config.echo = true;
        config.tunPersist = false;
        // SecureLink authenticates with username/password only (server CA, no
        // client cert/key), so suppress the client cert to avoid the core
        // treating the profile as an external-PKI profile.
        config.disableClientCert = true;
        for (int i = 0; i < peer_count; ++i)
        {
            const char *k = peer_keys ? peer_keys[i] : nullptr;
            const char *v = peer_vals ? peer_vals[i] : nullptr;
            if (k)
                config.peerInfo.emplace_back(k, v ? v : "");
        }

        EvalConfig eval = client->client.eval_config(config);
        if (eval.error)
        {
            if (msg_out)
                *msg_out = dup_cstr(eval.message);
            return 1;
        }

        if (!eval.autologin)
        {
            ProvideCreds creds;
            creds.username = username ? username : "";
            creds.password = password ? password : "";
            Status st = client->client.provide_creds(creds);
            if (st.error)
            {
                if (msg_out)
                    *msg_out = dup_cstr(st.message.empty() ? st.status : st.message);
                return 1;
            }
        }
        return 0;
    }
    catch (const std::exception &e)
    {
        if (msg_out)
            *msg_out = dup_cstr(e.what());
        return 1;
    }
}

int ovpn_client_connect(ovpn_client *client, char **msg_out)
{
    if (msg_out)
        *msg_out = nullptr;
    if (!client)
        return 1;
    try
    {
        Status st = client->client.connect();
        if (st.error)
        {
            if (msg_out)
                *msg_out = dup_cstr(st.message.empty() ? st.status : st.message);
            return 1;
        }
        return 0;
    }
    catch (const std::exception &e)
    {
        if (msg_out)
            *msg_out = dup_cstr(e.what());
        return 1;
    }
}

void ovpn_client_stop(ovpn_client *client)
{
    if (!client)
        return;
    try
    {
        client->client.stop();
    }
    catch (...)
    {
    }
}

char *ovpn_platform(void)
{
    try
    {
        return dup_cstr(OpenVPNClientHelper::platform());
    }
    catch (...)
    {
        return nullptr;
    }
}

void ovpn_string_free(char *s)
{
    std::free(s);
}

} // extern "C"
