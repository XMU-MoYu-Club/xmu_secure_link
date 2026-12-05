// Linux network helper support for OpenVPN3's --tun-builder callbacks.
//
// The unprivileged application performs SSO, loads the profile, and runs the
// OpenVPN protocol/data plane. This library function is called by the separate
// root helper only when OpenVPN3 asks to establish the TUN interface.

#include "ovpn_ffi.h"

#include <cstdlib>
#include <cstring>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>

#include <json/json.h>

#include <openvpn/common/clamp_typerange.hpp>
#include <openvpn/common/jsonhelper.hpp>
#include <openvpn/log/logsimple.hpp>
#include <openvpn/tun/tunmtu.hpp>

namespace openvpn::json {
using openvpn::numeric_util::clamp_notify;
}

#include <openvpn/tun/builder/capture.hpp>
#include <openvpn/tun/linux/client/tunnetlink.hpp>

namespace {

using namespace openvpn;
using LinuxTunSetup = TunLinuxSetup::Setup<TunNetlink::TunMethods>;

std::mutex g_mutex;
LinuxTunSetup *g_setup = nullptr;

char *dup_cstr(const std::string &s)
{
    char *p = static_cast<char *>(std::malloc(s.size() + 1));
    if (p)
        std::memcpy(p, s.c_str(), s.size() + 1);
    return p;
}

Json::Value parse_json(const char *text, const char *title)
{
    if (!text)
        throw std::runtime_error(std::string(title) + " is null");
    Json::CharReaderBuilder builder;
    std::unique_ptr<Json::CharReader> reader(builder.newCharReader());
    Json::Value root;
    std::string errors;
    if (!reader->parse(text, text + std::strlen(text), &root, &errors))
        throw std::runtime_error(std::string(title) + " JSON parse error: " + errors);
    return root;
}

void reset_locked()
{
    delete g_setup;
    g_setup = nullptr;
}

void rollback_locked(std::ostringstream &os)
{
    if (g_setup)
    {
        g_setup->destroy(os);
        reset_locked();
    }
}

} // namespace

extern "C" {

int ovpn_linux_tun_setup(const char *tun_json,
                         const char *config_json,
                         char **config_out,
                         char **log_out,
                         char **iface_out,
                         char **error_out)
{
    if (config_out)
        *config_out = nullptr;
    if (log_out)
        *log_out = nullptr;
    if (iface_out)
        *iface_out = nullptr;
    if (error_out)
        *error_out = nullptr;

    std::lock_guard<std::mutex> lock(g_mutex);
    std::ostringstream os;
    try
    {
        const Json::Value tun = parse_json(tun_json, "tun");
        TunBuilderCapture::Ptr capture = TunBuilderCapture::from_json(tun);
        capture->validate();

        LinuxTunSetup::Config config;
        if (config_json && *config_json)
            config.from_json(parse_json(config_json, "config"), "config");

        rollback_locked(os);
        g_setup = new LinuxTunSetup;
        int fd = g_setup->establish(*capture, &config, nullptr, os);
        if (fd < 0)
            throw std::runtime_error("Linux TUN setup returned an invalid file descriptor");

        if (config_out)
            *config_out = dup_cstr(config.to_json().toStyledString());
        if (log_out)
            *log_out = dup_cstr(os.str());
        if (iface_out)
            *iface_out = dup_cstr(config.iface_name);
        return fd;
    }
    catch (const std::exception &e)
    {
        rollback_locked(os);
        if (log_out)
            *log_out = dup_cstr(os.str());
        if (error_out)
            *error_out = dup_cstr(e.what());
        return -1;
    }
}

int ovpn_linux_tun_destroy(char **log_out, char **error_out)
{
    if (log_out)
        *log_out = nullptr;
    if (error_out)
        *error_out = nullptr;

    std::lock_guard<std::mutex> lock(g_mutex);
    std::ostringstream os;
    try
    {
        // The configured interface disappears when the client closes the last
        // dup of its TUN fd. Running OpenVPN's generated rollback actions here
        // would first bring the interface down (including an invalid MTU=0
        // netlink request) while the data plane may still be unwinding. Routes
        // and DNS are removed explicitly by AgentState::cleanup before this
        // function is called.
        reset_locked();
        if (log_out)
            *log_out = dup_cstr(os.str());
        return 0;
    }
    catch (const std::exception &e)
    {
        if (error_out)
            *error_out = dup_cstr(e.what());
        return 1;
    }
}

} // extern "C"
