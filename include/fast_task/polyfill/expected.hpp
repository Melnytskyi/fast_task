#ifndef FAST_TASK_INCLUDE_POLYFILL_EXPECTED
#define FAST_TASK_INCLUDE_POLYFILL_EXPECTED
#include <version>
#if defined(__cpp_lib_expected) && __cpp_lib_expected >= 202202L
#include <expected>
namespace fast_task::polyfill {
    using std::expected;
    using std::unexpected;
}
#else
#include <concepts>
#include <stdexcept>
#include <type_traits>
#include <utility>
#include <variant>

namespace fast_task::polyfill {
    template <class E>
    class unexpected {
        E val;

    public:
        constexpr explicit unexpected(E e) : val(std::move(e)) {}

        constexpr const E& error() const& noexcept {
            return val;
        }

        constexpr E& error() & noexcept {
            return val;
        }

        constexpr E&& error() && noexcept {
            return std::move(val);
        }
    };

    template <class T, class E>
    class expected {
        std::variant<T, unexpected<E>> m_var;

    public:
        constexpr expected()
            requires std::is_default_constructible_v<T>
            : m_var(std::in_place_type<T>) {}

        template <class U>
            requires (!std::same_as<std::remove_cvref_t<U>, expected> &&
                      !std::same_as<std::remove_cvref_t<U>, unexpected<E>> &&
                      std::is_constructible_v<T, U&&>)
        constexpr expected(U&& v)
            : m_var(std::in_place_type<T>, std::forward<U>(v)) {}

        constexpr expected(const unexpected<E>& unexp) : m_var(unexp) {}

        constexpr expected(unexpected<E>&& unexp) : m_var(std::move(unexp)) {}

        constexpr bool has_value() const noexcept {
            return std::holds_alternative<T>(m_var);
        }

        constexpr explicit operator bool() const noexcept {
            return has_value();
        }

        constexpr T& operator*() & noexcept {
            return std::get<T>(m_var);
        }

        constexpr const T& operator*() const& noexcept {
            return std::get<T>(m_var);
        }

        constexpr T* operator->() noexcept {
            return &std::get<T>(m_var);
        }

        constexpr const T* operator->() const noexcept {
            return &std::get<T>(m_var);
        }

        constexpr T&& operator*() && noexcept {
            return std::get<T>(std::move(m_var));
        }

        constexpr T& value() & {
            if (!has_value())
                throw std::runtime_error("fast_task::polyfill::expected has no value");
            return std::get<T>(m_var);
        }

        constexpr const T& value() const& {
            if (!has_value())
                throw std::runtime_error("fast_task::polyfill::expected has no value");
            return std::get<T>(m_var);
        }

        constexpr T&& value() && {
            if (!has_value())
                throw std::runtime_error("fast_task::polyfill::expected has no value");
            return std::get<T>(std::move(m_var));
        }

        template <class U>
        constexpr T value_or(U&& default_value) const& {
            return has_value() ? **this : static_cast<T>(std::forward<U>(default_value));
        }

        template <class U>
        constexpr T value_or(U&& default_value) && {
            return has_value() ? std::move(**this) : static_cast<T>(std::forward<U>(default_value));
        }

        constexpr E& error() & noexcept {
            return std::get<unexpected<E>>(m_var).error();
        }

        constexpr const E& error() const& noexcept {
            return std::get<unexpected<E>>(m_var).error();
        }

        constexpr E&& error() && noexcept {
            return std::get<unexpected<E>>(std::move(m_var)).error();
        }
    };

    template <class E>
    class expected<void, E> {
        std::variant<std::monostate, unexpected<E>> m_var;

    public:
        constexpr expected() noexcept : m_var(std::monostate{}) {}

        constexpr expected(const unexpected<E>& unexp) : m_var(unexp) {}

        constexpr expected(unexpected<E>&& unexp) : m_var(std::move(unexp)) {}

        constexpr bool has_value() const noexcept {
            return std::holds_alternative<std::monostate>(m_var);
        }

        constexpr explicit operator bool() const noexcept {
            return has_value();
        }

        constexpr void value() const {
            if (!has_value())
                throw std::runtime_error("fast_task::polyfill::expected has no value");
        }

        constexpr E& error() & noexcept {
            return std::get<unexpected<E>>(m_var).error();
        }

        constexpr const E& error() const& noexcept {
            return std::get<unexpected<E>>(m_var).error();
        }

        constexpr E&& error() && noexcept {
            return std::get<unexpected<E>>(std::move(m_var)).error();
        }
    };

} // namespace fast_task::polyfill
#endif

#endif /* FAST_TASK_INCLUDE_POLYFILL_EXPECTED */
