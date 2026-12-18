"""Small supervised sequence baselines. Rows are histories, not time steps."""
import numpy as np
from scipy.special import expit


def init(kind, seed, h=8):
    rng = np.random.default_rng(seed)
    shape = (10, 4*h) if kind == "lstm" else (6, h)
    w = rng.normal(0, 1/np.sqrt(shape[0]), shape)
    b = np.zeros(shape[1])
    if kind == "lstm":
        b[h:2*h] = 1.
    return [w, b, rng.normal(0, 1/np.sqrt(h), h), np.zeros(1)]


def forward(kind, params, x):
    w, b, v, c = params
    if kind == "cnn":
        windows = np.concatenate((x[:, :-2], x[:, 1:-1], x[:, 2:]), axis=2)
        z = np.tanh(windows @ w + b)
        hidden = z.mean(axis=1)
        cache = (windows, z)
    elif kind == "lstm":
        hidden = np.zeros((len(x), len(v)))
        state = np.zeros_like(hidden)
        cache = []
        for step in x.transpose(1,0,2):
            inp = np.concatenate((step, hidden), axis=1)
            a, f, o, g = np.split(inp @ w + b, 4, axis=1)
            a, f, o, g = expit(a), expit(f), expit(o), np.tanh(g)
            prev = state
            state = f*prev + a*g
            z = np.tanh(state)
            hidden = o*z
            cache.append((inp, a, f, o, g, prev, z))
    else:
        raise ValueError("architecture")
    return hidden @ v + c[0], hidden, cache


def gradient(kind, params, x, y, weights):
    w, b, v, _ = params
    logits, hidden, cache = forward(kind, params, x)
    scale = weights / weights.sum()
    loss = float(scale @ (np.logaddexp(0., logits) - y*logits))
    d = scale * (expit(logits) - y)
    dh = d[:, None]*v
    if kind == "cnn":
        windows, z = cache
        da = (dh[:, None, :] / z.shape[1]) * (1-z*z)
        dw = windows.reshape(-1, 6).T @ da.reshape(-1, len(v))
        db = da.sum(axis=(0,1))
    else:
        dw, db, dc = np.zeros_like(w), np.zeros_like(b), np.zeros_like(dh)
        for inp, a, f, o, g, prev, z in reversed(cache):
            dc = dc + dh*o*(1-z*z)
            da = np.concatenate((dc*g*a*(1-a), dc*prev*f*(1-f),
                                 dh*z*o*(1-o), dc*a*(1-g*g)), axis=1)
            dw += inp.T @ da
            db += da.sum(axis=0)
            dh = da @ w[2:].T
            dc = dc*f
    return loss, [dw, db, hidden.T @ d, np.array([d.sum()])]


def fit(kind, seed, x, y, weights):
    params = init(kind, seed)
    m = [np.zeros_like(a) for a in params]
    s = [np.zeros_like(a) for a in params]
    trace = []
    for step in range(1,81):
        loss, grads = gradient(kind, params, x, y, weights)
        trace.append(loss)
        for j, grad in enumerate(grads):
            m[j] = .9*m[j] + .1*grad
            s[j] = .999*s[j] + .001*grad**2
            params[j] -= .01*(m[j]/(1-.9**step))/(np.sqrt(s[j]/(1-.999**step))+1e-8)
    trace.append(gradient(kind, params, x, y, weights)[0])
    if not np.isfinite(trace).all():
        raise ValueError("nonfinite loss")
    return params, trace


def predict(kind, params, x):
    return np.concatenate([expit(forward(kind, params, x[i:i+2048])[0])
                           for i in range(0,len(x),2048)])

