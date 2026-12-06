# naf/rbac

Roles, permissions, and the rules for handing them out. `naf/auth` answers *is this
person allowed to* and says nothing about where that answer comes from; this is one
answer — grants kept in tables, a vocabulary declared in code, and a policy that
decides who may change either.

## Documentation

<https://nafphp.github.io/docs/rbac/>

## Install

```sh
composer require naf/rbac
vendor/bin/naf db:migrate up
vendor/bin/naf rbac:sync
```

## License

MIT

## Checking several scopes

When a screen checks permissions in several places, load them together before
calling `allows()`. Include `Scope::everywhere()` when the screen also checks
installation-wide permissions.

```php
use Naf\Rbac\Scope;
use function Naf\Rbac\rbac;

$places = [Scope::of('project', 7), Scope::of('project', 9)];
rbac()->preloadPermissions($userId, ...$places);
foreach ($places as $place) {
    if (rbac()->allows($userId, 'tickets.write', $place)) {
        // Offer the action for this project.
    }
}
```

This fills the existing per-request permission entries in batches of up to 200
distinct missing scopes. Empty results are remembered too. After changing grants
in the same request, call `rbac()->forget($userId)` before checking again. Use
`forget()` if a role change affects multiple users. Keep write-time authorization
checks against the current grants.
