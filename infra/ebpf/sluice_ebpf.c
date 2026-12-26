/* SPDX-License-Identifier: Apache-2.0 */
/*
 * Userspace TCX loader & per-CPU counter reader (`sluice-ebpf`) for
 * `sluice_rst_obs.bpf.o`.
 *
 * Commands:
 *   sluice-ebpf attach --obj <path> --pin-dir <dir> --iface <dev> [--iface <dev> ...] [--ingress-only]
 *   sluice-ebpf read   --pin-dir <dir> [--port <port> ...]
 *   sluice-ebpf detach --pin-dir <dir>
 */

#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/bpf.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/vfs.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "sluice_rst_common.h"

#ifndef BPF_FS_MAGIC
#define BPF_FS_MAGIC 0xcafe4a11UL
#endif

#define DEFAULT_PIN_DIR "/sys/fs/bpf/sluice"
#define MAX_IFACES      16
#define MAX_QUERY_PORTS 64

static int libbpf_silent_print(enum libbpf_print_level level, const char *fmt, va_list args)
{
	if (level == LIBBPF_DEBUG)
		return 0;
	return vfprintf(stderr, fmt, args);
}

static void print_json_escaped(const char *s)
{
	putchar('"');
	for (const unsigned char *p = (const unsigned char *)s; *p != '\0'; p++) {
		if (*p == '"' || *p == '\\') {
			putchar('\\');
			putchar((int)*p);
		} else if (*p >= 0x20 && *p < 0x7f) {
			putchar((int)*p);
		} else {
			printf("\\u%04x", (unsigned int)*p);
		}
	}
	putchar('"');
}

static void sanitize_name(const char *src, char *dst, size_t dst_len)
{
	size_t i = 0;
	for (; src[i] != '\0' && i + 1 < dst_len; i++) {
		char c = src[i];
		if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		    (c >= '0' && c <= '9') || c == '-' || c == '_') {
			dst[i] = c;
		} else {
			dst[i] = '_';
		}
	}
	dst[i] = '\0';
}

static int ensure_dir(const char *path)
{
	if (mkdir(path, 0755) == 0 || errno == EEXIST)
		return 0;
	return -errno;
}

static int attach_one_tcx(struct bpf_program *prog, unsigned int ifindex,
			  const char *pin_path, bool *used_order_first)
{
	struct bpf_link *link = NULL;

#ifdef BPF_F_BEFORE
	LIBBPF_OPTS(bpf_tcx_opts, opts_first,
		    .flags = BPF_F_BEFORE);
	link = bpf_program__attach_tcx(prog, (int)ifindex, &opts_first);
	if (link) {
		*used_order_first = true;
	} else {
		int saved_err = errno;
		if (saved_err == EINVAL) {
			LIBBPF_OPTS(bpf_tcx_opts, opts_default);
			link = bpf_program__attach_tcx(prog, (int)ifindex, &opts_default);
			*used_order_first = false;
		} else {
			errno = saved_err;
		}
	}
#else
	LIBBPF_OPTS(bpf_tcx_opts, opts_default);
	link = bpf_program__attach_tcx(prog, (int)ifindex, &opts_default);
	*used_order_first = false;
#endif

	if (!link)
		return -errno;

	(void)unlink(pin_path);
	int err = bpf_link__pin(link, pin_path);
	if (err != 0) {
		bpf_link__destroy(link);
		return err;
	}

	/*
	 * Closing the local handle leaves the kernel bpf_link alive because
	 * bpffs holds an active reference at pin_path until detached/unlinked.
	 */
	bpf_link__destroy(link);
	return 0;
}

struct iface_attach_plan {
	const char *name;
	unsigned int ifindex;
	char ingress_pin[PATH_MAX];
	char egress_pin[PATH_MAX];
};

static int cmd_attach(int argc, char **argv)
{
	const char *obj_path = NULL;
	const char *pin_dir = DEFAULT_PIN_DIR;
	const char *ifaces[MAX_IFACES];
	size_t iface_count = 0;
	bool attach_egress = true;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--obj") == 0 && i + 1 < argc) {
			obj_path = argv[++i];
		} else if (strcmp(argv[i], "--pin-dir") == 0 && i + 1 < argc) {
			pin_dir = argv[++i];
		} else if (strcmp(argv[i], "--iface") == 0 && i + 1 < argc) {
			if (iface_count >= MAX_IFACES) {
				fprintf(stderr, "sluice-ebpf: too many --iface arguments (max %d)\n",
					MAX_IFACES);
				return 2;
			}
			ifaces[iface_count++] = argv[++i];
		} else if (strcmp(argv[i], "--ingress-only") == 0) {
			attach_egress = false;
		} else {
			fprintf(stderr, "sluice-ebpf attach: unknown argument: %s\n", argv[i]);
			return 2;
		}
	}

	if (!obj_path || iface_count == 0) {
		fprintf(stderr,
			"usage: sluice-ebpf attach --obj <sluice_rst_obs.bpf.o> "
			"--iface <dev> [--iface <dev> ...] [--pin-dir <dir>] [--ingress-only]\n");
		return 2;
	}

	char stats_pin[PATH_MAX];
	char global_pin[PATH_MAX];
	int n_stats = snprintf(stats_pin, sizeof(stats_pin), "%s/sluice_rst_stats", pin_dir);
	int n_global = snprintf(global_pin, sizeof(global_pin), "%s/sluice_rst_global", pin_dir);
	if (n_stats < 0 || (size_t)n_stats >= sizeof(stats_pin) ||
	    n_global < 0 || (size_t)n_global >= sizeof(global_pin)) {
		fprintf(stderr, "sluice-ebpf: pin_dir path too long: %s\n", pin_dir);
		return 1;
	}

	/* Pre-validate all target interfaces and pin paths before pinning any object. */
	struct iface_attach_plan *plans = calloc(iface_count, sizeof(*plans));
	if (!plans) {
		fprintf(stderr, "sluice-ebpf: out of memory\n");
		return 1;
	}

	for (size_t i = 0; i < iface_count; i++) {
		unsigned int ifindex = if_nametoindex(ifaces[i]);
		if (ifindex == 0) {
			fprintf(stderr, "sluice-ebpf: interface %s not found: %s\n",
				ifaces[i], strerror(errno));
			free(plans);
			return 1;
		}
		char safe_if[IF_NAMESIZE + 8];
		sanitize_name(ifaces[i], safe_if, sizeof(safe_if));
		int n_in = snprintf(plans[i].ingress_pin, sizeof(plans[i].ingress_pin),
				    "%s/link_%s_ingress", pin_dir, safe_if);
		int n_eg = snprintf(plans[i].egress_pin, sizeof(plans[i].egress_pin),
				    "%s/link_%s_egress", pin_dir, safe_if);
		if (n_in < 0 || (size_t)n_in >= sizeof(plans[i].ingress_pin) ||
		    n_eg < 0 || (size_t)n_eg >= sizeof(plans[i].egress_pin)) {
			fprintf(stderr, "sluice-ebpf: link pin path too long for %s\n", ifaces[i]);
			free(plans);
			return 1;
		}
		plans[i].name = ifaces[i];
		plans[i].ifindex = ifindex;
	}

	int err = ensure_dir(pin_dir);
	if (err != 0) {
		fprintf(stderr, "sluice-ebpf: mkdir %s failed: %s\n", pin_dir, strerror(-err));
		free(plans);
		return 1;
	}

	struct bpf_object *obj = bpf_object__open_file(obj_path, NULL);
	if (!obj) {
		fprintf(stderr, "sluice-ebpf: bpf_object__open_file(%s) failed: %s\n",
			obj_path, strerror(errno));
		free(plans);
		return 1;
	}

	const char *pinned_paths[2 + MAX_IFACES * 2];
	size_t pinned_count = 0;

	err = bpf_object__load(obj);
	if (err != 0) {
		fprintf(stderr, "sluice-ebpf: bpf_object__load failed: %s\n", strerror(-err));
		goto fail;
	}

	struct bpf_map *stats_map = bpf_object__find_map_by_name(obj, "sluice_rst_stats");
	struct bpf_map *global_map = bpf_object__find_map_by_name(obj, "sluice_rst_global");
	struct bpf_program *prog_in = bpf_object__find_program_by_name(obj, "sluice_rst_ingress");
	struct bpf_program *prog_eg = bpf_object__find_program_by_name(obj, "sluice_rst_egress");

	if (!stats_map || !global_map || !prog_in || (attach_egress && !prog_eg)) {
		fprintf(stderr, "sluice-ebpf: required maps or TCX programs missing in %s\n",
			obj_path);
		goto fail;
	}

	(void)unlink(stats_pin);
	(void)unlink(global_pin);

	if ((err = bpf_map__pin(stats_map, stats_pin)) != 0) {
		fprintf(stderr, "sluice-ebpf: failed to pin %s: %s\n", stats_pin, strerror(-err));
		goto fail;
	}
	pinned_paths[pinned_count++] = stats_pin;

	if ((err = bpf_map__pin(global_map, global_pin)) != 0) {
		fprintf(stderr, "sluice-ebpf: failed to pin %s: %s\n", global_pin, strerror(-err));
		goto fail;
	}
	pinned_paths[pinned_count++] = global_pin;

	bool all_order_first = true;
	size_t attached_links = 0;

	for (size_t i = 0; i < iface_count; i++) {
		bool first = false;
		err = attach_one_tcx(prog_in, plans[i].ifindex, plans[i].ingress_pin, &first);
		if (err != 0) {
			fprintf(stderr, "sluice-ebpf: TCX ingress attach on %s failed: %s\n",
				plans[i].name, strerror(-err));
			goto fail;
		}
		pinned_paths[pinned_count++] = plans[i].ingress_pin;
		all_order_first = all_order_first && first;
		attached_links++;

		if (attach_egress) {
			bool first_eg = false;
			err = attach_one_tcx(prog_eg, plans[i].ifindex, plans[i].egress_pin, &first_eg);
			if (err != 0) {
				fprintf(stderr, "sluice-ebpf: TCX egress attach on %s failed: %s\n",
					plans[i].name, strerror(-err));
				goto fail;
			}
			pinned_paths[pinned_count++] = plans[i].egress_pin;
			all_order_first = all_order_first && first_eg;
			attached_links++;
		}
	}

	bpf_object__close(obj);
	free(plans);

	printf("{\"attached\":true,\"loader\":\"sluice-ebpf\",\"mode\":\"tcx\",\"order\":");
	print_json_escaped(all_order_first ? "Order::First" : "default");
	printf(",\"pin_dir\":");
	print_json_escaped(pin_dir);
	printf(",\"stats_map\":");
	print_json_escaped(stats_pin);
	printf(",\"global_map\":");
	print_json_escaped(global_pin);
	printf(",\"ingress\":true,\"egress\":%s,\"links\":%zu,\"interfaces\":[",
	       attach_egress ? "true" : "false", attached_links);
	for (size_t i = 0; i < iface_count; i++) {
		if (i > 0)
			putchar(',');
		print_json_escaped(ifaces[i]);
	}
	printf("]}\n");
	return 0;

fail:
	while (pinned_count > 0) {
		(void)unlink(pinned_paths[--pinned_count]);
	}
	(void)rmdir(pin_dir);
	bpf_object__close(obj);
	free(plans);
	return 1;
}

static int sum_global_slot(int fd, __u32 key, int ncpus, struct sluice_global_stats *out)
{
	struct sluice_global_stats *per_cpu = calloc((size_t)ncpus, sizeof(*per_cpu));
	if (!per_cpu)
		return -ENOMEM;

	int err = bpf_map_lookup_elem(fd, &key, per_cpu);
	if (err != 0) {
		int saved = -errno;
		free(per_cpu);
		return saved;
	}

	memset(out, 0, sizeof(*out));
	for (int c = 0; c < ncpus; c++) {
		out->tcp_packets += per_cpu[c].tcp_packets;
		out->syn_packets += per_cpu[c].syn_packets;
		out->fin_packets += per_cpu[c].fin_packets;
		out->rst_packets += per_cpu[c].rst_packets;
	}
	free(per_cpu);
	return 0;
}

static int sum_port_slot(int fd, __u32 port, int ncpus, struct sluice_port_stats *per_cpu,
			 struct sluice_port_stats *out)
{
	memset(per_cpu, 0, (size_t)ncpus * sizeof(*per_cpu));
	if (bpf_map_lookup_elem(fd, &port, per_cpu) != 0)
		return -errno;

	memset(out, 0, sizeof(*out));
	for (int c = 0; c < ncpus; c++) {
		out->tcp_packets += per_cpu[c].tcp_packets;
		out->syn_packets += per_cpu[c].syn_packets;
		out->fin_packets += per_cpu[c].fin_packets;
		out->rst_packets += per_cpu[c].rst_packets;
		out->rst_from_port += per_cpu[c].rst_from_port;
	}
	return 0;
}

static int cmd_read(int argc, char **argv)
{
	const char *pin_dir = DEFAULT_PIN_DIR;
	__u32 ports[MAX_QUERY_PORTS];
	size_t port_count = 0;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--pin-dir") == 0 && i + 1 < argc) {
			pin_dir = argv[++i];
		} else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
			if (port_count >= MAX_QUERY_PORTS) {
				fprintf(stderr, "sluice-ebpf: too many --port arguments\n");
				return 2;
			}
			char *end = NULL;
			unsigned long p = strtoul(argv[++i], &end, 10);
			if (!end || *end != '\0' || p > 65535UL) {
				fprintf(stderr, "sluice-ebpf: invalid port value\n");
				return 2;
			}
			ports[port_count++] = (__u32)p;
		} else {
			fprintf(stderr, "sluice-ebpf read: unknown argument: %s\n", argv[i]);
			return 2;
		}
	}

	int ncpus = libbpf_num_possible_cpus();
	if (ncpus <= 0) {
		fprintf(stderr, "sluice-ebpf: libbpf_num_possible_cpus failed\n");
		return 1;
	}

	char stats_pin[PATH_MAX];
	char global_pin[PATH_MAX];
	int n_stats = snprintf(stats_pin, sizeof(stats_pin), "%s/sluice_rst_stats", pin_dir);
	int n_global = snprintf(global_pin, sizeof(global_pin), "%s/sluice_rst_global", pin_dir);
	if (n_stats < 0 || (size_t)n_stats >= sizeof(stats_pin) ||
	    n_global < 0 || (size_t)n_global >= sizeof(global_pin)) {
		fprintf(stderr, "sluice-ebpf: pin_dir path too long: %s\n", pin_dir);
		return 1;
	}

	int stats_fd = bpf_obj_get(stats_pin);
	if (stats_fd < 0) {
		fprintf(stderr, "sluice-ebpf: bpf_obj_get(%s) failed: %s\n",
			stats_pin, strerror(errno));
		return 1;
	}
	int global_fd = bpf_obj_get(global_pin);
	if (global_fd < 0) {
		fprintf(stderr, "sluice-ebpf: bpf_obj_get(%s) failed: %s\n",
			global_pin, strerror(errno));
		close(stats_fd);
		return 1;
	}

	struct sluice_global_stats g_in, g_eg;
	if (sum_global_slot(global_fd, SLUICE_DIR_INGRESS, ncpus, &g_in) != 0 ||
	    sum_global_slot(global_fd, SLUICE_DIR_EGRESS, ncpus, &g_eg) != 0) {
		fprintf(stderr, "sluice-ebpf: failed reading sluice_rst_global\n");
		close(global_fd);
		close(stats_fd);
		return 1;
	}

	struct sluice_port_stats *scratch = calloc((size_t)ncpus, sizeof(*scratch));
	if (!scratch) {
		close(global_fd);
		close(stats_fd);
		return 1;
	}

	printf("{\"num_possible_cpus\":%d,\"global\":{", ncpus);
	printf("\"ingress\":{\"tcp_packets\":%" PRIu64 ",\"syn_packets\":%" PRIu64
	       ",\"fin_packets\":%" PRIu64 ",\"rst_packets\":%" PRIu64 "},",
	       (uint64_t)g_in.tcp_packets, (uint64_t)g_in.syn_packets,
	       (uint64_t)g_in.fin_packets, (uint64_t)g_in.rst_packets);
	printf("\"egress\":{\"tcp_packets\":%" PRIu64 ",\"syn_packets\":%" PRIu64
	       ",\"fin_packets\":%" PRIu64 ",\"rst_packets\":%" PRIu64 "},",
	       (uint64_t)g_eg.tcp_packets, (uint64_t)g_eg.syn_packets,
	       (uint64_t)g_eg.fin_packets, (uint64_t)g_eg.rst_packets);
	printf("\"total_rst_packets\":%" PRIu64 "},\"ports\":{",
	       (uint64_t)(g_in.rst_packets + g_eg.rst_packets));

	bool first_port = true;
	if (port_count > 0) {
		for (size_t i = 0; i < port_count; i++) {
			struct sluice_port_stats st;
			if (sum_port_slot(stats_fd, ports[i], ncpus, scratch, &st) != 0)
				continue;
			if (!first_port)
				putchar(',');
			first_port = false;
			printf("\"%" PRIu32 "\":{\"tcp_packets\":%" PRIu64
			       ",\"syn_packets\":%" PRIu64 ",\"fin_packets\":%" PRIu64
			       ",\"rst_packets\":%" PRIu64 ",\"rst_from_port\":%" PRIu64
			       ",\"rst_total\":%" PRIu64 "}",
			       (uint32_t)ports[i], (uint64_t)st.tcp_packets,
			       (uint64_t)st.syn_packets, (uint64_t)st.fin_packets,
			       (uint64_t)st.rst_packets, (uint64_t)st.rst_from_port,
			       (uint64_t)(st.rst_packets + st.rst_from_port));
		}
	} else {
		for (__u32 p = 1; p < SLUICE_MAX_PORTS; p++) {
			struct sluice_port_stats st;
			if (sum_port_slot(stats_fd, p, ncpus, scratch, &st) != 0)
				continue;
			if (st.tcp_packets == 0 && st.rst_packets == 0 && st.rst_from_port == 0)
				continue;
			if (!first_port)
				putchar(',');
			first_port = false;
			printf("\"%" PRIu32 "\":{\"tcp_packets\":%" PRIu64
			       ",\"syn_packets\":%" PRIu64 ",\"fin_packets\":%" PRIu64
			       ",\"rst_packets\":%" PRIu64 ",\"rst_from_port\":%" PRIu64
			       ",\"rst_total\":%" PRIu64 "}",
			       (uint32_t)p, (uint64_t)st.tcp_packets,
			       (uint64_t)st.syn_packets, (uint64_t)st.fin_packets,
			       (uint64_t)st.rst_packets, (uint64_t)st.rst_from_port,
			       (uint64_t)(st.rst_packets + st.rst_from_port));
		}
	}

	printf("}}\n");
	free(scratch);
	close(global_fd);
	close(stats_fd);
	return 0;
}

static bool is_expected_sluice_pin_name(const char *name)
{
	return strcmp(name, "sluice_rst_stats") == 0 ||
	       strcmp(name, "sluice_rst_global") == 0 ||
	       strncmp(name, "link_", 5) == 0;
}

static int cmd_detach(int argc, char **argv)
{
	const char *pin_dir = DEFAULT_PIN_DIR;

	for (int i = 0; i < argc; i++) {
		if (strcmp(argv[i], "--pin-dir") == 0 && i + 1 < argc) {
			pin_dir = argv[++i];
		} else {
			fprintf(stderr, "sluice-ebpf detach: unknown argument: %s\n", argv[i]);
			return 2;
		}
	}

	struct statfs sfs;
	if (statfs(pin_dir, &sfs) != 0) {
		if (errno == ENOENT) {
			printf("{\"detached\":true,\"pin_dir\":");
			print_json_escaped(pin_dir);
			printf(",\"removed_pins\":0}\n");
			return 0;
		}
		fprintf(stderr, "sluice-ebpf detach: statfs(%s) failed: %s\n",
			pin_dir, strerror(errno));
		return 1;
	}
	if ((unsigned long)sfs.f_type != (unsigned long)BPF_FS_MAGIC) {
		fprintf(stderr,
			"sluice-ebpf detach: refusing to unlink %s (not bpffs: f_type=0x%lx, expected 0x%lx)\n",
			pin_dir, (unsigned long)sfs.f_type, (unsigned long)BPF_FS_MAGIC);
		return 1;
	}

	size_t removed = 0;
	DIR *dir = opendir(pin_dir);
	if (dir) {
		struct dirent *ent;
		while ((ent = readdir(dir)) != NULL) {
			if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0)
				continue;
			if (!is_expected_sluice_pin_name(ent->d_name)) {
				fprintf(stderr,
					"sluice-ebpf detach: skipping unexpected pin entry %s/%s\n",
					pin_dir, ent->d_name);
				continue;
			}
			char full[PATH_MAX];
			int n_full = snprintf(full, sizeof(full), "%s/%s", pin_dir, ent->d_name);
			if (n_full < 0 || (size_t)n_full >= sizeof(full))
				continue;
			if (unlink(full) == 0)
				removed++;
		}
		closedir(dir);
		if (strcmp(pin_dir, "/sys/fs/bpf") != 0 && strcmp(pin_dir, "/sys/fs/bpf/") != 0) {
			(void)rmdir(pin_dir);
		}
	}

	printf("{\"detached\":true,\"pin_dir\":");
	print_json_escaped(pin_dir);
	printf(",\"removed_pins\":%zu}\n", removed);
	return 0;
}

int main(int argc, char **argv)
{
	libbpf_set_print(libbpf_silent_print);

	if (argc < 2) {
		fprintf(stderr, "usage: sluice-ebpf <attach|read|detach> [options]\n");
		return 2;
	}

	if (strcmp(argv[1], "attach") == 0)
		return cmd_attach(argc - 2, argv + 2);
	if (strcmp(argv[1], "read") == 0)
		return cmd_read(argc - 2, argv + 2);
	if (strcmp(argv[1], "detach") == 0)
		return cmd_detach(argc - 2, argv + 2);

	fprintf(stderr, "sluice-ebpf: unknown subcommand: %s\n", argv[1]);
	return 2;
}
