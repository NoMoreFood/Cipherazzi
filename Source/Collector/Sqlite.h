#pragma once

#include <sqlite3.h>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>

namespace Cipherazzi::Sqlite
{
struct DatabaseCloser { void operator()(sqlite3* value) const; };
struct StatementCloser { void operator()(sqlite3_stmt* value) const; };
using Database = std::unique_ptr<sqlite3, DatabaseCloser>;
using Statement = std::unique_ptr<sqlite3_stmt, StatementCloser>;

// Each helper throws the connection's SQLite error message when the statement fails.
Database openWriter(const std::string& path, const char* error);
[[nodiscard]] bool beginMaintenance(sqlite3* database);
void initializeEmpty(sqlite3* database, int pageSize, const char* error);
Statement prepare(sqlite3* database, const char* sql);
void execute(sqlite3* database, const char* sql);
int64_t scalar(sqlite3* database, const char* sql);
int64_t scalar(const Statement& statement);
void stepDone(sqlite3_stmt* statement);
[[nodiscard]] bool next(sqlite3_stmt* statement);

inline const char* text(sqlite3_stmt* statement, int column)
{
    return reinterpret_cast<const char*>(sqlite3_column_text(statement, column));
}

inline int bindValue(sqlite3_stmt* statement, int index, int64_t value)
{
    return sqlite3_bind_int64(statement, index, value);
}

inline int bindValue(sqlite3_stmt* statement, int index, const char* value)
{
    return sqlite3_bind_text(statement, index, value, -1, SQLITE_TRANSIENT);
}

inline int bindValue(sqlite3_stmt* statement, int index, std::string_view value)
{
    return sqlite3_bind_text64(statement, index, value.data(), value.size(), SQLITE_TRANSIENT, SQLITE_UTF8);
}

inline int bindValue(sqlite3_stmt* statement, int index, std::span<const uint8_t> value)
{
    return sqlite3_bind_blob64(statement, index, value.data(), value.size(), SQLITE_TRANSIENT);
}

// Text that stays unchanged until the statement has been stepped, so SQLite reads it in place without a copy.
struct Unchanged
{
    const std::string& value;
};

inline int bindValue(sqlite3_stmt* statement, int index, Unchanged text)
{
    // Binding by terminator marks the value terminated, so SQL functions reading it need no terminated copy.
    const auto& value = text.value;
    return !value.contains('\0') ?
        sqlite3_bind_text(statement, index, value.c_str(), -1, SQLITE_STATIC) :
        sqlite3_bind_text64(statement, index, value.data(), value.size(), SQLITE_STATIC, SQLITE_UTF8);
}

template<class T>
std::optional<T> when(bool present, T value)
{
    return present ? std::optional{value} : std::nullopt;
}

template<class T>
int bindValue(sqlite3_stmt* statement, int index, const std::optional<T>& value)
{
    return value ? bindValue(statement, index, *value) : sqlite3_bind_null(statement, index);
}

// Bind consecutive parameters and return the position for the next group.
template<class... Values>
int bindAt(sqlite3_stmt* statement, int index, const Values&... values)
{
    if (((bindValue(statement, index++, values) != SQLITE_OK) || ...))
        throw std::runtime_error(sqlite3_errmsg(sqlite3_db_handle(statement)));
    return index;
}

template<class... Values>
sqlite3_stmt* bind(const Statement& statement, const Values&... values)
{
    auto* query = statement.get();
    sqlite3_reset(query);
    sqlite3_clear_bindings(query);
    if constexpr (sizeof...(values) > 0)
        bindAt(query, 1, values...);
    return query;
}

// Finish a single-row lookup before the next writer can invalidate this connection's WAL snapshot.
template<class... Values>
[[nodiscard]] std::optional<std::string> readText(const Statement& statement, const Values&... values)
{
    auto* query = Sqlite::bind(statement, values...);
    const std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_reset)> reset(query, sqlite3_reset);
    if (!next(query) || sqlite3_column_type(query, 0) == SQLITE_NULL)
        return std::nullopt;
    const auto* value = text(query, 0);
    if (!value)
        throw std::runtime_error(sqlite3_errmsg(sqlite3_db_handle(query)));
    return std::string(value, sqlite3_column_bytes(query, 0));
}

template<class... Values>
void execute(const Statement& statement, const Values&... values)
{
    stepDone(Sqlite::bind(statement, values...));
}
}
