<?php

declare(strict_types=1);

namespace Fellowship\Tests;

use BleedingDeacons\WpMocks\WpState;
use Fellowship\Core\RateLimiter;

/*
 * How the limiter counts. What it allows is in CoreUnitsTest.
 */

covers(RateLimiter::class);

beforeEach(function () {
    WpState::$transients = [];
});

it('counts in the object cache when there is one', function () {
    $limiter = new RateLimiter();
    $limiter->overLimit('k', 3, 60);
    $limiter->overLimit('k', 3, 60);

    expect(array_values(WpState::$transients))->toBe([2]);
});

describe('without an object cache', function () {
    beforeEach(function () {
        $GLOBALS['no_object_cache'] = true;
        $this->realWpdb = $GLOBALS['wpdb'] ?? null;
        $this->db = new \BleedingDeacons\WpMocks\Doubles\FakeWpdb();
        $GLOBALS['wpdb'] = $this->db;
    });

    afterEach(function () {
        unset($GLOBALS['no_object_cache']);
        $GLOBALS['wpdb'] = $this->realWpdb;
    });

    it('has the database add to the count, and goes by what it answers', function (int $rows, int $count, bool $refused) {
        // Two rows changed means it added to a counter that was there.
        $this->db->queryResult = $rows;
        $this->db->insert_id = $count;

        expect((new RateLimiter())->overLimit('k', 3, 60))->toBe($refused)
            ->and($this->db->queries)->toHaveCount(1)
            ->and($this->db->lastQuery())->toContain("'_transient_fship_rl_", 'LAST_INSERT_ID(option_value + 1)');
    })->with([
        'the first of all' => [1, 977, false],
        'the last allowed' => [2, 3, false],
        // A get_transient() read before others counted would have let this by.
        'one too many'     => [2, 4, true],
    ]);

    it('gives a new counter an end, so that WordPress clears it away', function () {
        (new RateLimiter())->overLimit('k', 3, 60);

        $timeouts = array_filter(WpState::$options, static fn (string $name): bool => str_starts_with($name, '_transient_timeout_fship_rl_'), ARRAY_FILTER_USE_KEY);

        expect($timeouts)->toHaveCount(1)
            ->and((int) reset($timeouts))->toBeGreaterThan(time() + 60);
    });

    it('lets the caller through when the count cannot be stored', function () {
        $this->db->queryResult = false;

        expect((new RateLimiter())->overLimit('k', 1, 60))->toBeFalse();
    });
});
