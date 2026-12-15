// Copyright Danyil Melnytskyi 2026-Present
//
// Distributed under the Boost Software License, Version 1.0.
// (See accompanying file LICENSE or copy at
// http://www.boost.org/LICENSE_1_0.txt)

#include <vector>

#include <tasks/core/execution/task_accounting.hpp>
#include <tasks/core/notify/pool_wake.hpp>
#include <tasks/core/pool/pool_dormant.hpp>
#include <tasks/core/pool/pool_storage.hpp>
#include <tasks/core/pool/router.hpp>
#include <tasks/core/runtime/runtime.hpp>
#include <tasks/util/log.hpp>

namespace fast_task {
    void shutdown_pool(worker_pool_storage& storage, bool abort_tasks) {
        {
            fast_task::lock_guard guard(storage.no_race);
            if (storage.closing)
                return;
            storage.closing = true;
        }
        if (!storage.is_global)
            glob.driver.unregister_driver_pool(storage.pool_index);
        storage.runtime.stop_requested.store(true, std::memory_order_release);
        storage.runtime.paused.store(false, std::memory_order_release);
        if (storage.config.allow_implicit_start)
            refresh_implicit_pool();
        drop_dormant_grants(storage);
        auto retire_workers = [&storage] {
            const uint16_t active = static_cast<uint16_t>(storage.threads.active() + storage.threads.pending());
            for (uint16_t i = 0; i < active; ++i)
                storage.ops.queue.requeue(storage, nullptr);
            wake_control(storage);
        };

        auto wait_until_quiet = [&storage](auto&& done, auto&& poke, const char* phase) {
            if (done())
                return;
            poke();
            storage.threads.lifecycle_event().wait_with_diagnostics(
                done,
                "pool_shutdown",
                phase,
                [&storage, phase](const char* comp, const char*) {
                    const auto snap = storage.threads.snapshot();
                    fast_task::detail::log_printf(
                        fast_task::log_level::warning,
                        comp,
                        "shutdown_pool('%s', idx=%u) waiting >5s on %s (active=%u, live=%u, foreign=%u, dormant=%u, b_in=%u, b_out=%u)",
                        storage.config.name.c_str(),
                        static_cast<unsigned>(storage.pool_index),
                        phase,
                        static_cast<unsigned>(snap.active),
                        static_cast<unsigned>(snap.live),
                        static_cast<unsigned>(snap.foreign),
                        static_cast<unsigned>(snap.dormant),
                        static_cast<unsigned>(snap.borrowed_in),
                        static_cast<unsigned>(snap.borrowed_out)
                    );
                }
            );
        };

        auto wake = [&storage] {
            wake_control(storage);
        };

        auto all_retired = [&storage] {
            return storage.threads.active() == 0 &&
                   storage.threads.live() == 0 &&
                   storage.threads.foreign() == 0 &&
                   storage.threads.pending() == 0;
        };
        auto retire_or_wake = [&retire_workers] {
            retire_workers();
        };
        wait_until_quiet(all_retired, retire_or_wake, "worker retirement");

        auto no_dormant = [&storage] {
            return storage.threads.dormant() == 0;
        };
        auto no_borrowed_in = [&storage] {
            return storage.threads.borrowed_in() == 0;
        };
        auto no_borrowed_out = [&storage] {
            return storage.threads.borrowed_out() == 0;
        };
        wait_until_quiet(no_dormant, wake, "dormant release");
        wait_until_quiet(no_borrowed_in, wake, "borrowed_in release");
        wait_until_quiet(no_borrowed_out, wake, "borrowed_out release");

        const uint8_t old_pool_index = storage.pool_index;
        const uint32_t old_slot_token = storage.slot_token();
        if (!storage.is_global) {
            release_pool_slot(old_pool_index);
            storage.pool_index = global_pool_index;
            storage.pool_gen = 0;
        }

        std::vector<task_object*> drained;
        storage.ops.queue.drain_all(storage, drained);

        for (task_object* obj : drained) {
            task curr_task = task::adopt(obj);
            if (!curr_task)
                continue;
            if (!abort_tasks) {
                if (obj->get_pool_slot() == old_slot_token)
                    retarget_task(*obj, global_storage());
                transfer_task(std::move(curr_task));
                continue;
            }
            auto& data = get_data(curr_task);
            uint32_t acc_pool_slot = task_object::unassigned_pool_slot;
            const bool claimed = data.claim_completion_for_end(&acc_pool_slot);
            if (claimed && acc_pool_slot != task_object::unassigned_pool_slot)
                task_mark_completed(data, nullptr, acc_pool_slot, false);
            data.publish_ended_and_notify(false, false);
            if (claimed && acc_pool_slot != task_object::unassigned_pool_slot)
                task_notify_completed(nullptr, acc_pool_slot);
        }

        if (!storage.is_global &&
            !glob.shutdown.executors_down.load(std::memory_order_acquire) &&
            glob.driver.driver_needed()) {
            if (glob.driver.try_claim()) {
                driver_context::lock_guard driver_guard(glob.driver, std::adopt_lock);
                glob.driver.poll(nullptr);
            }
            if (glob.driver.driver_needed())
                glob.driver.handoff();
        }
    }
}
