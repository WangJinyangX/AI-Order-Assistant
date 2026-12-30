package com.ai.assistant.testing;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.TimeUnit;

/**
 * Test-only bridge to the scoped, verified local MySQL fixture supervisor.
 * It must never prepare or fall back to an image or use daily configuration.
 */
public final class OwnedMySqlFixture implements AutoCloseable {
  private final String fixtureClass;
  private final String nonce = UUID.randomUUID().toString().replace("-", "");
  private String database = "test";
  private String username = "test";
  private String password = "test";
  private int port;
  private boolean attempted;
  private boolean closed;

  public OwnedMySqlFixture(Class<?> fixtureClass) {
    this.fixtureClass = fixtureClass.getSimpleName();
  }

  public OwnedMySqlFixture withDatabaseName(String name) {
    if (attempted || !name.matches("[a-z0-9_]+")) {
      throw new IllegalStateException("Invalid owned fixture database");
    }
    database = name;
    return this;
  }

  public OwnedMySqlFixture withUsername(String name) {
    if (attempted || !"test".equals(name)) {
      throw new IllegalStateException("Only the original synthetic test user is accepted");
    }
    username = name;
    return this;
  }

  public OwnedMySqlFixture withPassword(String value) {
    if (attempted || !"test".equals(value)) {
      throw new IllegalStateException("Only the original synthetic fixture password is accepted");
    }
    password = value;
    return this;
  }

  public synchronized void start() {
    if (closed) throw new IllegalStateException("Owned MySQL fixture is closed");
    if (attempted) {
      if (isRunning()) return;
      throw new IllegalStateException("Previously started owned database is no longer running");
    }
    attempted = true;
    try {
      var result = invoke("start", "--class-name", fixtureClass, "--database", database);
      if (!result.matches("[0-9]{1,5}")) {
        throw new IllegalStateException("No verified loopback MySQL port returned");
      }
      port = Integer.parseInt(result);
      if (port <= 0 || port > 65535) throw new IllegalStateException("Invalid fixture port");
      // Match the old MySQLContainer readiness behavior without changing the
      // URL handed to any original application or business test.
      try (var connection =
              DriverManager.getConnection(
                  getJdbcUrl() + "?useSSL=false&allowPublicKeyRetrieval=true&connectTimeout=5000&socketTimeout=5000",
                  username,
                  password);
          var resultSet = connection.createStatement().executeQuery("SELECT 1")) {
        if (!resultSet.next() || resultSet.getInt(1) != 1) {
          throw new IllegalStateException("Authenticated JDBC readiness did not pass");
        }
      }
    } catch (RuntimeException | SQLException failure) {
      try {
        stop();
      } catch (RuntimeException cleanup) {
        failure.addSuppressed(cleanup);
      }
      throw new IllegalStateException("Owned MySQL fixture could not start", failure);
    }
  }

  public synchronized boolean isRunning() {
    return attempted && !closed && port > 0 && "running".equals(invoke("status"));
  }

  public synchronized String getJdbcUrl() {
    if (port <= 0 || closed) throw new IllegalStateException("No live owned MySQL fixture");
    return "jdbc:mysql://127.0.0.1:" + port + "/" + database;
  }

  public String getDatabaseName() {
    return database;
  }

  public String getUsername() {
    return username;
  }

  public String getPassword() {
    return password;
  }

  public synchronized void stop() {
    if (!closed && attempted) {
      invoke("stop");
    }
    port = 0;
    closed = true;
  }

  @Override
  public void close() {
    stop();
  }

  private static String required(String key) {
    String value = System.getenv(key);
    if (value == null || value.isBlank()) {
      throw new IllegalStateException("Run tests with the owned MySQL fixture supervisor");
    }
    return value;
  }

  private String invoke(String action, String... options) {
    var command =
        new ArrayList<>(
            List.of(
                required("AI_ORDER_TEST_PYTHON"),
                "-B",
                required("AI_ORDER_TEST_FIXTURE_SCRIPT"),
                action,
                "--state",
                required("AI_ORDER_TEST_FIXTURE_STATE"),
                "--nonce",
                nonce));
    command.addAll(List.of(options));
    Process process = null;
    try {
      process = new ProcessBuilder(command).redirectErrorStream(true).start();
      if (!process.waitFor(300, TimeUnit.SECONDS)) {
        process.destroyForcibly();
        throw new IllegalStateException("Owned fixture command timed out: " + action);
      }
      byte[] output = process.getInputStream().readNBytes(8193);
      if (output.length > 8192 || process.exitValue() != 0) {
        throw new IllegalStateException("Owned fixture command failed: " + action);
      }
      return new String(output, StandardCharsets.UTF_8).strip();
    } catch (IOException failure) {
      throw new IllegalStateException("Cannot execute owned fixture command: " + action, failure);
    } catch (InterruptedException failure) {
      Thread.currentThread().interrupt();
      throw new IllegalStateException("Owned fixture command interrupted: " + action, failure);
    } finally {
      if (process != null && process.isAlive()) process.destroyForcibly();
    }
  }
}
