#include <pthread.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <sys/epoll.h>
#include <semaphore.h>

int bwl_cond_ready(void);

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_other = PTHREAD_MUTEX_INITIALIZER;

/* POSITIVE: a blocking recv runs while the mutex is held. */
void bwl_recv_held(int fd) {
    char buf[1024];
    pthread_mutex_lock(&g_lock);
    recv(fd, buf, sizeof(buf), 0);
    pthread_mutex_unlock(&g_lock);
}

/* NEGATIVE: the blocking call runs after the lock is released. */
void bwl_recv_after_unlock(int fd) {
    char buf[1024];
    pthread_mutex_lock(&g_lock);
    pthread_mutex_unlock(&g_lock);
    recv(fd, buf, sizeof(buf), 0);
}

/* NEGATIVE: the blocking call runs before the lock is acquired. */
void bwl_recv_before_lock(int fd) {
    char buf[1024];
    recv(fd, buf, sizeof(buf), 0);
    pthread_mutex_lock(&g_lock);
    pthread_mutex_unlock(&g_lock);
}

/* NEGATIVE: MSG_DONTWAIT makes the recv non-blocking. */
void bwl_recv_nonblock(int fd) {
    char buf[1024];
    pthread_mutex_lock(&g_lock);
    recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    pthread_mutex_unlock(&g_lock);
}

/* POSITIVE: the success branch of a trylock holds the lock, so recv is a
   blocking call while held. */
void bwl_trylock_success(int fd) {
    char buf[1024];
    if (pthread_mutex_trylock(&g_lock) == 0) {
        recv(fd, buf, sizeof(buf), 0);
        pthread_mutex_unlock(&g_lock);
    }
}

/* NEGATIVE: the failure branch of a trylock does NOT hold the lock. */
void bwl_trylock_failure(int fd) {
    char buf[1024];
    if (pthread_mutex_trylock(&g_lock) != 0) {
        recv(fd, buf, sizeof(buf), 0);
    }
}

/* NEGATIVE: pthread_cond_wait releases the mutex while waiting, so the wait
   itself is not a "blocking call while holding the lock". */
void bwl_cond_wait(int fd, pthread_cond_t *cond) {
    pthread_mutex_lock(&g_lock);
    while (!bwl_cond_ready()) {
        pthread_cond_wait(cond, &g_lock);
    }
    pthread_mutex_unlock(&g_lock);
}

/* POSITIVE: a blocking file read while the mutex is held. */
void bwl_read_held(int fd) {
    char buf[64];
    pthread_mutex_lock(&g_lock);
    read(fd, buf, sizeof(buf));
    pthread_mutex_unlock(&g_lock);
}

/* POSITIVE: system() waits for a subprocess while the mutex is held. */
void bwl_system_held(const char *cmd) {
    pthread_mutex_lock(&g_lock);
    system(cmd);
    pthread_mutex_unlock(&g_lock);
}

/* POSITIVE: pthread_join waits for a thread while the mutex is held. */
void bwl_join_held(pthread_t t) {
    pthread_mutex_lock(&g_lock);
    pthread_join(t, 0);
    pthread_mutex_unlock(&g_lock);
}

/* NEGATIVE: a zero-timeout poll is a non-blocking poll. */
void bwl_poll_zero(struct pollfd *fds, int n) {
    pthread_mutex_lock(&g_lock);
    poll(fds, (nfds_t)n, 0);
    pthread_mutex_unlock(&g_lock);
}

/* POSITIVE: a positive-timeout poll can still block while the lock is held. */
void bwl_poll_wait(struct pollfd *fds, int n) {
    pthread_mutex_lock(&g_lock);
    poll(fds, (nfds_t)n, 5000);
    pthread_mutex_unlock(&g_lock);
}

/* NEGATIVE: a blocking call protected by a DIFFERENT lock must not be confused
   with g_lock — g_other is released before the recv, so no lock is held. */
void bwl_different_lock(int fd) {
    char buf[1024];
    pthread_mutex_lock(&g_other);
    pthread_mutex_unlock(&g_other);
    recv(fd, buf, sizeof(buf), 0);
}

/* POSITIVE: g_other held while a blocking call runs (the other lock, reported
   on its own name). */
void bwl_other_held(int fd) {
    char buf[1024];
    pthread_mutex_lock(&g_other);
    recv(fd, buf, sizeof(buf), 0);
    pthread_mutex_unlock(&g_other);
}

/* The entry point keeps the positive functions reachable for the call-reach
   filter in the end-to-end planner test. */
int main(void) {
    bwl_recv_held(0);
    bwl_recv_after_unlock(0);
    bwl_recv_before_lock(0);
    bwl_recv_nonblock(0);
    bwl_trylock_success(0);
    bwl_trylock_failure(0);
    bwl_read_held(0);
    bwl_system_held("true");
    bwl_join_held((pthread_t){0});
    bwl_poll_zero(0, 0);
    bwl_poll_wait(0, 0);
    bwl_different_lock(0);
    bwl_other_held(0);
    return 0;
}
