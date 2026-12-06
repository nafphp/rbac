<?php

declare(strict_types=1);

namespace Tests\Unit;

use Naf\Rbac\Definition\PermissionDefinition;
use Naf\Rbac\Migrations\M202609200001Rbac;
use Naf\Rbac\Permissions\Everything;
use Naf\Rbac\Rbac;
use Naf\Rbac\Registry\RoleRegistry;
use Naf\Rbac\Repository\AssignmentRepository;
use Naf\Rbac\Scope;
use PDO;
use PDOStatement;

final class PermissionBatchTest extends PolicyTestCase
{
    public function testBatchMatchesIndividualChecksIncludingWildcardsAndEverything(): void
    {
        $this->permissions->add(new PermissionDefinition('publish', 'Publish', '', 'Posts', 10));
        $this->person(1, [$this->role('reader', ['read'])]);
        $this->person(1, [$this->role('editor', ['read', 'write'], scopeType: 'project')], Scope::allOf('project'));
        $this->person(1, [$this->role('owner', [Everything::KEY, 'legacy'], scopeType: 'project')], Scope::of('project', 2));
        $this->person(2, [$this->role('other', ['private'])]);
        $places = [Scope::everywhere(), Scope::allOf('project'), Scope::of('project', 2),
            Scope::of('project', 3), Scope::of('board', 2), Scope::of('project', 2)];
        $expected = [];
        foreach ($places as $place) {
            $expected[(string) $place] = $this->assignments->permissionsOf(1, $place);
        }
        self::assertSame($expected, $this->assignments->permissionsForScopes(1, ...$places));
        self::assertSame([], $this->assignments->permissionsForScopes(1));
    }

    public function testEmptyResultsAreRememberedAndForgetReloadsRevokedGrants(): void
    {
        $rbac   = new Rbac($this->permissions, new RoleRegistry($this->permissions), $this->roles, $this->assignments, $this->policy);
        $first  = Scope::of('project', 1);
        $second = Scope::of('project', 2);
        $role   = $this->role('editor', ['write'], scopeType: 'project');
        $this->person(1, [$role], $first);
        $rbac->preloadPermissions(1, $first, $second);
        $this->person(1, [], $first);
        $this->person(1, [$role], $second);
        $rbac->preloadPermissions(1, $first, $second, Scope::everywhere());
        self::assertTrue($rbac->allows(1, 'write', $first));
        self::assertFalse($rbac->allows(1, 'write', $second));
        self::assertFalse($rbac->allows(2, 'write', $first));
        $rbac->forget(1);
        $rbac->preloadPermissions(1, $first, $second);
        self::assertFalse($rbac->allows(1, 'write', $first));
        self::assertTrue($rbac->allows(1, 'write', $second));
    }

    public function testOneStatementFillsMissingPlacesEvenWhenNobodyHasAGrant(): void
    {
        $db = new class ('sqlite::memory:') extends PDO {
            public int $queries = 0;

            public function prepare(string $query, array $options = []): PDOStatement|false
            {
                $this->queries++;

                return parent::prepare($query, $options);
            }
        };
        (new M202609200001Rbac())->up($db);
        $assignments = new AssignmentRepository($db, $this->permissions);
        $rbac        = new Rbac($this->permissions, new RoleRegistry($this->permissions), $this->roles, $assignments, $this->policy);
        $places      = [Scope::everywhere(), Scope::allOf('project'), Scope::of('project', 7)];
        $db->queries = 0;
        $rbac->preloadPermissions(1, ...$places);
        $rbac->preloadPermissions(1, ...$places);
        foreach ($places as $place) {
            self::assertFalse($rbac->allows(1, 'write', $place));
        }
        self::assertSame(1, $db->queries);
        $rbac->forget();
        self::assertFalse($rbac->allows(1, 'write'));
        self::assertSame(2, $db->queries);
    }

    public function testManyPlacesRetainTheirOwnResultsAcrossBatches(): void
    {
        $places = array_map(static fn(int $i) => Scope::of('project', $i), range(1, 501));
        $role   = $this->role('editor', ['write'], scopeType: 'project');
        $this->person(1, [$role], $places[500]);
        $results = $this->assignments->permissionsForScopes(1, ...$places);
        self::assertCount(501, $results);
        self::assertSame([], $results['project:1']);
        self::assertSame(['write'], $results['project:501']);
    }
}
