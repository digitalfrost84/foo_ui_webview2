#include "pch.h"
#include "window/StartupPresentationCoordinator.h"

namespace {

// Mirrors MainWindow::ApplyStartupPresentationDecision + MainWindow::TryCommitStartupReveal
// (src/window/MainWindow.cpp:1787-2066) so any contract drift between coordinator state
// and MainWindow's projection guard is caught directly in unit tests.
struct MainWindowRevealHarness {
    StartupPresentationCoordinator coordinator;
    bool startupRevealCommitted = false;
    bool shortTimerArmed = true;
    bool fallbackTimerArmed = false;
    int showWindowCalls = 0;
    bool lastFallbackUsed = false;

    void SyncProjection() {
        startupRevealCommitted = coordinator.GetSnapshot().revealCommitted;
    }

    void ApplyDecision(const StartupPresentationCoordinatorDecision& decision) {
        if (decision.cancelFallbackTimer) {
            fallbackTimerArmed = false;
        }
        if (decision.armFallbackTimer) {
            if (!startupRevealCommitted) {
                fallbackTimerArmed = true;
                shortTimerArmed = false;
            }
        }
        if (!decision.commitReveal) {
            SyncProjection();
            return;
        }
        TryCommitStartupReveal();
    }

    void TryCommitStartupReveal(bool validHwnd = true) {
        SyncProjection();
        const auto snapshot = coordinator.GetSnapshot();
        if (startupRevealCommitted) {
            return;
        }
        if (!validHwnd) {
            coordinator.MarkClosed();
            SyncProjection();
            return;
        }
        coordinator.MarkRevealStarted(snapshot.fallbackUsed);
        SyncProjection();
        shortTimerArmed = false;
        fallbackTimerArmed = false;
        lastFallbackUsed = snapshot.fallbackUsed;
        ++showWindowCalls;
    }
};

}  // namespace

TEST(StartupPresentationCoordinator, VisualReadyReachesShowWindowExactlyOnce) {
    MainWindowRevealHarness h;

    const auto navDecision = h.coordinator.OnNavigationCompleted(true, true);
    EXPECT_FALSE(navDecision.commitReveal);
    EXPECT_TRUE(navDecision.armFallbackTimer);
    h.ApplyDecision(navDecision);
    EXPECT_FALSE(h.shortTimerArmed);
    EXPECT_TRUE(h.fallbackTimerArmed);
    EXPECT_EQ(h.showWindowCalls, 0);

    const auto readyDecision = h.coordinator.OnVisualReadySignal("overlay-gone", true);
    ASSERT_TRUE(readyDecision.commitReveal);
    // Regression guard (BUG-SR3): revealCommitted must stay false until MarkRevealStarted()
    // runs inside TryCommitStartupReveal(), otherwise MainWindow bails out before ShowWindow().
    EXPECT_FALSE(h.coordinator.GetSnapshot().revealCommitted);

    h.ApplyDecision(readyDecision);
    EXPECT_EQ(h.showWindowCalls, 1);
    EXPECT_FALSE(h.lastFallbackUsed);
    EXPECT_TRUE(h.startupRevealCommitted);
    EXPECT_FALSE(h.fallbackTimerArmed);
    EXPECT_FALSE(h.shortTimerArmed);
}

TEST(StartupPresentationCoordinator, VisualReadyBeforeNavigationCommitsOnNavigationCompleted) {
    MainWindowRevealHarness h;

    // StartupProbeScript can emit visualReady prior to NavigationCompleted arriving.
    const auto earlyVisual = h.coordinator.OnVisualReadySignal("probe-first-paint", true);
    EXPECT_FALSE(earlyVisual.commitReveal);
    EXPECT_TRUE(h.coordinator.GetSnapshot().visualReadySignaled);

    const auto navDecision = h.coordinator.OnNavigationCompleted(true, true);
    ASSERT_TRUE(navDecision.commitReveal);
    EXPECT_FALSE(navDecision.fallbackUsed);
    EXPECT_FALSE(navDecision.armFallbackTimer);

    h.ApplyDecision(navDecision);
    EXPECT_EQ(h.showWindowCalls, 1);
    EXPECT_FALSE(h.lastFallbackUsed);
}

TEST(StartupPresentationCoordinator, ChromeNotReadyWaitsForOnChromeReady) {
    MainWindowRevealHarness h;

    const auto navDecision = h.coordinator.OnNavigationCompleted(true, /*chromeReady=*/false);
    EXPECT_FALSE(navDecision.commitReveal);
    EXPECT_TRUE(navDecision.armFallbackTimer);
    h.ApplyDecision(navDecision);

    const auto visualDecision = h.coordinator.OnVisualReadySignal("overlay-gone", /*chromeReady=*/false);
    EXPECT_FALSE(visualDecision.commitReveal);
    EXPECT_EQ(h.showWindowCalls, 0);

    const auto chromeDecision = h.coordinator.OnChromeReady();
    ASSERT_TRUE(chromeDecision.commitReveal);
    EXPECT_TRUE(chromeDecision.cancelFallbackTimer);
    EXPECT_FALSE(chromeDecision.fallbackUsed);

    h.ApplyDecision(chromeDecision);
    EXPECT_EQ(h.showWindowCalls, 1);
    EXPECT_FALSE(h.fallbackTimerArmed);
}

TEST(StartupPresentationCoordinator, WindowReadyRecordsStateWithoutCommittingReveal) {
    MainWindowRevealHarness h;

    // Automatic DOMContentLoaded sources are ignored completely.
    EXPECT_FALSE(h.coordinator.OnWindowReadySignal("auto-dom-content-loaded", true).commitReveal);
    EXPECT_FALSE(h.coordinator.GetSnapshot().windowReadySignaled);

    // Explicit windowReady records technical readiness but never commits reveal without visualReady/fallback.
    EXPECT_FALSE(h.coordinator.OnWindowReadySignal("app-mounted", true).commitReveal);
    EXPECT_TRUE(h.coordinator.GetSnapshot().windowReadySignaled);

    const auto navDecision = h.coordinator.OnNavigationCompleted(true, true);
    EXPECT_FALSE(navDecision.commitReveal);
    EXPECT_TRUE(navDecision.armFallbackTimer);
    h.ApplyDecision(navDecision);
    EXPECT_EQ(h.showWindowCalls, 0);

    const auto fallback = h.coordinator.OnFallbackTimerFired();
    ASSERT_TRUE(fallback.commitReveal);
    EXPECT_TRUE(fallback.fallbackUsed);
    h.ApplyDecision(fallback);
    EXPECT_EQ(h.showWindowCalls, 1);
}

TEST(StartupPresentationCoordinator, StartMinimizedDefersSettlementUntilVisibleRestore) {
    StartupPresentationCoordinator coord;
    ASSERT_TRUE(coord.OnNavigationCompleted(true, true).armFallbackTimer);
    const auto commit = coord.OnVisualReadySignal("overlay-gone", true);
    ASSERT_TRUE(commit.commitReveal);

    // MainWindow::TryCommitStartupReveal while minimized or hidden-to-tray commits revealStarted
    // but leaves revealSettling=true until first unminimized restore settles SteadyState chrome.
    coord.MarkRevealStarted(commit.fallbackUsed);
    EXPECT_TRUE(coord.GetSnapshot().revealCommitted);
    EXPECT_TRUE(coord.GetSnapshot().revealSettling);

    // Upon WM_SIZE restore -> FinalizeStartupRevealSettlement():
    coord.MarkRevealSettled();
    EXPECT_FALSE(coord.GetSnapshot().revealSettling);
    EXPECT_EQ(coord.GetSnapshot().phase, "revealed");
}

TEST(StartupPresentationCoordinator, ShortRevealTimerReachesShowWindowBeforeNavigation) {
    MainWindowRevealHarness h;

    const auto decision = h.coordinator.ForceFallbackReveal();
    ASSERT_TRUE(decision.commitReveal);
    ASSERT_TRUE(decision.fallbackUsed);
    EXPECT_FALSE(h.coordinator.GetSnapshot().revealCommitted);

    h.ApplyDecision(decision);
    EXPECT_EQ(h.showWindowCalls, 1);
    EXPECT_TRUE(h.lastFallbackUsed);
    EXPECT_TRUE(h.startupRevealCommitted);
}

TEST(StartupPresentationCoordinator, ReentrantTimerBeforeMarkRevealStartedCannotDoubleCommit) {
    StartupPresentationCoordinator coord;
    ASSERT_TRUE(coord.OnNavigationCompleted(true, true).armFallbackTimer);

    const auto first = coord.OnVisualReadySignal("overlay-gone", true);
    ASSERT_TRUE(first.commitReveal);
    EXPECT_FALSE(coord.GetSnapshot().revealCommitted);

    // Re-entrant events before MainWindow calls MarkRevealStarted() must be fenced.
    EXPECT_FALSE(coord.OnFallbackTimerFired().commitReveal);
    EXPECT_FALSE(coord.ForceFallbackReveal().commitReveal);
    EXPECT_FALSE(coord.OnChromeReady().commitReveal);

    coord.MarkRevealStarted(first.fallbackUsed);
    EXPECT_TRUE(coord.GetSnapshot().revealCommitted);
    EXPECT_FALSE(coord.GetSnapshot().revealPending);
    EXPECT_TRUE(coord.GetSnapshot().revealSettling);
}

TEST(StartupPresentationCoordinator, NavigationFailureRevealsViaFallback) {
    MainWindowRevealHarness h;

    const auto decision = h.coordinator.OnNavigationCompleted(false, true);
    ASSERT_TRUE(decision.commitReveal);
    ASSERT_TRUE(decision.fallbackUsed);
    EXPECT_FALSE(h.coordinator.GetSnapshot().revealCommitted);

    h.ApplyDecision(decision);
    EXPECT_EQ(h.showWindowCalls, 1);
    EXPECT_TRUE(h.lastFallbackUsed);
}

TEST(StartupPresentationCoordinator, InvalidHwndOnCommitMarksClosedCleanly) {
    MainWindowRevealHarness h;

    const auto decision = h.coordinator.ForceFallbackReveal();
    ASSERT_TRUE(decision.commitReveal);
    h.TryCommitStartupReveal(/*validHwnd=*/false);

    EXPECT_EQ(h.showWindowCalls, 0);
    EXPECT_FALSE(h.startupRevealCommitted);
    EXPECT_FALSE(h.coordinator.GetSnapshot().revealPending);
    EXPECT_EQ(h.coordinator.GetSnapshot().phase, "hidden");
    EXPECT_FALSE(h.coordinator.ForceFallbackReveal().commitReveal);
}
