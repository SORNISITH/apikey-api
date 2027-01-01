# apikey-api: Keys for other programs

**[Example](https://sornisith.github.io/example/apikey-api)**

Gives a user keys with read or write rights per path and a request limit.

## Configuration

```go
keys := apikeyapi.New(apikeyapi.Config{
	Router: r, Auth: auth, DB: db.DB, Dialect: string(db.Dialect),
	Scopes: map[string]string{"/api/notes": "notes"},
})
err := keys.Init()
err = notesapi.New(notesapi.Config{Router: r, Auth: keys.Authenticator(), DB: db.DB}).Init()
```

```sh
curl -H "Authorization: Bearer nzk_..." https://example.com/api/notes
```

### Config

| Field | Type | Default |
| --- | --- | --- |
| `Router` | `gin.IRouter` | required |
| `Auth` | `authapi.Authenticator` | required |
| `DB` | `*sql.DB` | required |
| `Dialect` | `string` | `"sqlite"` |
| `Table` | `string` | `"nz_api_keys"` |
| `Prefix` | `string` | `"/api/keys"` |
| `Scopes` | `map[string]string` | none = keys reach nothing |
| `PerMinute` | `int` | `60` |
| `Shared` | `bool` | `false`: each server counts alone; `true`: all servers count `PerMinute` together in `DB` |
| `MaxKeys` | `int` | `10` |
| `Logger` | `*slog.Logger` | `slog.Default()` |

## Custom

```go
err = keys.DeleteUser(ctx, userID)
```

## API

- `New(config)`, `Init()`, `Authenticator()`
- `Create(ctx, userID, name, scopes, life) (Key, token, error)`, `Delete(ctx, userID, id)`, `DeleteUser(ctx, userID)`

## Endpoints

| Method | Path | Returns |
| --- | --- | --- |
| `GET` | `/api/keys` | keys of the user |
| `POST` | `/api/keys` `{"name": "shop", "scopes": ["notes:read"], "days": 90}` | `201` key and token, shown once |
| `DELETE` | `/api/keys/:id` | `204` |

## Limits

- A module must read the user with its `Config.Auth`, not with `authapi.CurrentUser`.
- A key user has only `ID`.
- A key keeps working until it is deleted or ends, also for a blocked user.
- `Shared` writes to the database for each request of a key.

## Example

```sh
go run ./example # http://127.0.0.1:8081
```

- A demo login lets everyone in: for your own computer only.
