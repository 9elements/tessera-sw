// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

/// Concurrent work with a hang guard.
///
/// A thread stuck in the module (a lock never released) cannot be cancelled,
/// and the fixture's teardown would then wait for the module lock forever.
/// run_threads() therefore ends the process with a failure when its threads
/// are not done by the deadline, so a hang shows as a failed case, not as a
/// ctest timeout.

#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <functional>
#include <gtest/gtest.h>
#include <latch>
#include <mutex>
#include <thread>
#include <vector>

/// How long concurrent work may take before it counts as a hang: an order of
/// magnitude above the slowest run seen (an ASan build of the module), and no
/// upper bound on how fast the work must be.
constexpr std::chrono::seconds kHangDeadline{ 60 };

/// Run work(0) to work(n - 1) on n threads, started together so their calls
/// interleave, and wait for all of them. Past kHangDeadline the case fails and
/// the process exits. `work` must not use gtest assertions: it hands its
/// results back for the calling thread to check.
inline void run_threads(size_t n, const std::function<void(size_t)> &work)
{
    std::latch start(static_cast<std::ptrdiff_t>(n));
    std::mutex m;
    std::condition_variable cv;
    size_t done = 0;
    std::vector<std::thread> workers;
    for (size_t i = 0; i < n; i++)
    {
        workers.emplace_back([&, i] {
            start.arrive_and_wait();
            work(i);
            std::lock_guard<std::mutex> g(m);
            done++;
            cv.notify_all();
        });
    }
    std::unique_lock<std::mutex> lk(m);
    if (!cv.wait_for(lk, kHangDeadline, [&] { return done == n; }))
    {
        ADD_FAILURE() << (n - done) << " of " << n << " threads still running after "
                      << kHangDeadline.count() << " s: a call hangs";
        std::fflush(stdout);
        std::_Exit(EXIT_FAILURE); /* the stuck threads use this frame's locals */
    }
    lk.unlock();
    for (std::thread &t : workers)
    {
        t.join();
    }
}
