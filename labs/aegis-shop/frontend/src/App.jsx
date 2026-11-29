import { useCallback, useEffect, useState } from "react";

async function api(path, options = {}) {
  const { headers, ...rest } = options;
  const response = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(headers || {}) },
    ...rest
  });
  const text = await response.text();
  let body = null;
  if (text) {
    try {
      body = JSON.parse(text);
    } catch {
      body = { detail: text };
    }
  }
  if (!response.ok) {
    const detail =
      body && body.detail ? body.detail : `Request failed (${response.status})`;
    throw new Error(typeof detail === "string" ? detail : JSON.stringify(detail));
  }
  return body;
}

function Login({ onLogin }) {
  const [username, setUsername] = useState("alice");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError("");
    try {
      const data = await api("/api/login", {
        method: "POST",
        body: JSON.stringify({ username, password })
      });
      onLogin(data.user);
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="login-shell">
      <section className="login-card">
        <h1>Aegis Shop</h1>
        <p className="muted">
          Lab target only. Seeded lab accounts are listed in the lab README.
        </p>
        <form onSubmit={submit}>
          <label>
            Username
            <input
              value={username}
              onChange={(event) => setUsername(event.target.value)}
              autoComplete="username"
            />
          </label>
          <label>
            Password
            <input
              type="password"
              value={password}
              onChange={(event) => setPassword(event.target.value)}
              autoComplete="current-password"
            />
          </label>
          {error ? <p className="error">{error}</p> : null}
          <button type="submit" disabled={busy}>
            {busy ? "Signing in..." : "Sign in"}
          </button>
        </form>
      </section>
    </main>
  );
}

function OrderDetail({ order }) {
  return (
    <div>
      <p>
        <strong>Order {order.id}</strong>{" "}
        <span className="muted">({order.status})</span>
      </p>
      <p className="muted">
        Owner: {order.owner.name} ({order.owner.email})
      </p>
      <ul>
        {order.items.map((item) => (
          <li key={item.sku}>
            {item.quantity} x {item.name} at {item.unit_price.toFixed(2)}
          </li>
        ))}
      </ul>
      <p>
        Total: {order.total.toFixed(2)} {order.currency}
      </p>
    </div>
  );
}

export default function App() {
  const [booting, setBooting] = useState(true);
  const [user, setUser] = useState(null);
  const [tab, setTab] = useState("orders");
  const [orders, setOrders] = useState([]);
  const [selectedOrder, setSelectedOrder] = useState(null);
  const [users, setUsers] = useState([]);
  const [selectedUser, setSelectedUser] = useState(null);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  const loadOrders = useCallback(async () => {
    const data = await api("/api/orders");
    setOrders(data.orders);
  }, []);

  useEffect(() => {
    let cancelled = false;
    api("/api/me")
      .then((data) => {
        if (!cancelled) {
          setUser(data.user);
        }
      })
      .catch(() => {
        if (!cancelled) {
          setUser(null);
        }
      })
      .finally(() => {
        if (!cancelled) {
          setBooting(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    if (!user) {
      return;
    }
    if (tab === "orders") {
      loadOrders().catch((err) => setError(err.message));
    }
    if (tab === "admin" && user.role === "admin") {
      api("/api/admin/users")
        .then((data) => setUsers(data.users))
        .catch((err) => setError(err.message));
    }
  }, [user, tab, loadOrders]);

  function handleLogin(nextUser) {
    setUser(nextUser);
    setTab("orders");
    setError("");
    setNotice("");
    setSelectedOrder(null);
    setSelectedUser(null);
  }

  async function handleLogout() {
    try {
      await api("/api/logout", { method: "POST" });
    } catch {
      // Lab target: clear local state even if the logout request fails.
    }
    setUser(null);
    setOrders([]);
    setSelectedOrder(null);
    setUsers([]);
    setSelectedUser(null);
    setError("");
    setNotice("");
  }

  async function openOrder(orderId) {
    setError("");
    try {
      const data = await api(`/api/orders/${orderId}`);
      setSelectedOrder(data.order);
    } catch (err) {
      setError(err.message);
    }
  }

  async function openUser(userId) {
    setError("");
    try {
      const data = await api(`/api/admin/users/${userId}`);
      setSelectedUser(data);
    } catch (err) {
      setError(err.message);
    }
  }

  async function runCheckout() {
    setError("");
    setNotice("");
    try {
      await api("/api/checkout", {
        method: "POST",
        body: JSON.stringify({
          stage: "cart",
          items: [
            {
              sku: "AEGIS-MUG",
              name: "Aegis Mug",
              quantity: 1,
              unit_price: 12.5
            }
          ]
        })
      });
      await api("/api/checkout", {
        method: "POST",
        body: JSON.stringify({
          stage: "address",
          address: {
            name: user.name,
            line1: "1 Lab Way",
            city: "Testville",
            postal_code: "00000",
            country: "Lab"
          }
        })
      });
      const paid = await api("/api/checkout", {
        method: "POST",
        body: JSON.stringify({
          stage: "pay",
          payment_method: "card_lab_stub"
        })
      });
      setNotice(`Checkout confirmed as order ${paid.order.id}.`);
      await loadOrders();
    } catch (err) {
      setError(err.message);
    }
  }

  function selectTab(nextTab) {
    setTab(nextTab);
    setError("");
    setNotice("");
  }

  if (booting) {
    return (
      <main className="login-shell">
        <p className="muted">Loading Aegis Shop...</p>
      </main>
    );
  }

  if (!user) {
    return <Login onLogin={handleLogin} />;
  }

  return (
    <div className="app">
      <header>
        <div>
          <h1>Aegis Shop</h1>
          <p className="muted">
            Signed in as {user.name} ({user.email}) - role: {user.role}
          </p>
        </div>
        <button type="button" className="secondary" onClick={handleLogout}>
          Sign out
        </button>
      </header>

      <nav>
        <button
          type="button"
          className={tab === "orders" ? "active" : ""}
          onClick={() => selectTab("orders")}
        >
          Orders
        </button>
        <button
          type="button"
          className={tab === "checkout" ? "active" : ""}
          onClick={() => selectTab("checkout")}
        >
          Checkout
        </button>
        {user.role === "admin" ? (
          <button
            type="button"
            className={tab === "admin" ? "active" : ""}
            onClick={() => selectTab("admin")}
          >
            Admin
          </button>
        ) : null}
      </nav>

      {error ? <p className="error">{error}</p> : null}
      {notice ? <p className="notice">{notice}</p> : null}

      {tab === "orders" ? (
        <section className="grid">
          <div className="panel">
            <h2>My orders</h2>
            {orders.length === 0 ? (
              <p className="muted">No orders.</p>
            ) : (
              <table>
                <thead>
                  <tr>
                    <th>ID</th>
                    <th>Status</th>
                    <th>Total</th>
                    <th />
                  </tr>
                </thead>
                <tbody>
                  {orders.map((order) => (
                    <tr key={order.id}>
                      <td>{order.id}</td>
                      <td>{order.status}</td>
                      <td>
                        {order.total.toFixed(2)} {order.currency}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="secondary"
                          onClick={() => openOrder(order.id)}
                        >
                          View
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
          <div className="panel">
            <h2>Order detail</h2>
            {selectedOrder ? (
              <OrderDetail order={selectedOrder} />
            ) : (
              <p className="muted">Select an order.</p>
            )}
          </div>
        </section>
      ) : null}

      {tab === "checkout" ? (
        <section className="panel">
          <h2>Multi-step checkout</h2>
          <p className="muted">
            Runs cart, then address, then pay against the lab API with a fixed
            demo cart.
          </p>
          <button type="button" onClick={runCheckout}>
            Run demo checkout
          </button>
        </section>
      ) : null}

      {tab === "admin" && user.role === "admin" ? (
        <section className="grid">
          <div className="panel">
            <h2>Users</h2>
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Username</th>
                  <th>Email</th>
                  <th>Role</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {users.map((entry) => (
                  <tr key={entry.id}>
                    <td>{entry.id}</td>
                    <td>{entry.username}</td>
                    <td>{entry.email}</td>
                    <td>{entry.role}</td>
                    <td>
                      <button
                        type="button"
                        className="secondary"
                        onClick={() => openUser(entry.id)}
                      >
                        View
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="panel">
            <h2>User detail</h2>
            {selectedUser ? (
              <div>
                <p>
                  <strong>{selectedUser.user.name}</strong> (
                  {selectedUser.user.email})
                </p>
                <p className="muted">
                  Username: {selectedUser.user.username} - role:{" "}
                  {selectedUser.user.role}
                </p>
                <p className="muted">
                  Orders:{" "}
                  {selectedUser.orders.length > 0
                    ? selectedUser.orders.map((order) => order.id).join(", ")
                    : "none"}
                </p>
              </div>
            ) : (
              <p className="muted">Select a user.</p>
            )}
          </div>
        </section>
      ) : null}
    </div>
  );
}
