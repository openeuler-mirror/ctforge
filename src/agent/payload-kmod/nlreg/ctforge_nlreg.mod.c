#include <linux/module.h>
#define INCLUDE_VERMAGIC
#include <linux/build-salt.h>
#include <linux/elfnote-lto.h>
#include <linux/export-internal.h>
#include <linux/vermagic.h>
#include <linux/compiler.h>

#ifdef CONFIG_UNWINDER_ORC
#include <asm/orc_header.h>
ORC_HEADER;
#endif

BUILD_SALT;
BUILD_LTO_INFO;

MODULE_INFO(vermagic, VERMAGIC_STRING);
MODULE_INFO(name, KBUILD_MODNAME);

__visible struct module __this_module
__section(".gnu.linkonce.this_module") = {
	.name = KBUILD_MODNAME,
	.init = init_module,
#ifdef CONFIG_MODULE_UNLOAD
	.exit = cleanup_module,
#endif
	.arch = MODULE_ARCH_INIT,
};

#ifdef CONFIG_RETPOLINE
MODULE_INFO(retpoline, "Y");
#endif



static const struct modversion_info ____versions[]
__used __section("__versions") = {
	{ 0x86db8d24, "netlink_unicast" },
	{ 0x2df237fa, "kfree_skb_reason" },
	{ 0x5b8239ca, "__x86_return_thunk" },
	{ 0x7240a66f, "__stack_chk_guard" },
	{ 0x656e4a6e, "snprintf" },
	{ 0x15ba50a6, "jiffies" },
	{ 0x3a8db252, "mod_timer" },
	{ 0xf0fdf6cb, "__stack_chk_fail" },
	{ 0x6ee4e86b, "netlink_capable" },
	{ 0x6509818, "init_net" },
	{ 0x74696a21, "__netlink_kernel_create" },
	{ 0xd058781f, "init_timer_key" },
	{ 0x122c3a7e, "_printk" },
	{ 0xb1862407, "timer_delete_sync" },
	{ 0x44ca0f88, "netlink_kernel_release" },
	{ 0x2867d627, "param_ops_uint" },
	{ 0xbdfb6dbb, "__fentry__" },
	{ 0x754d539c, "strlen" },
	{ 0x77e9dca7, "__alloc_skb" },
	{ 0x1451efec, "__nlmsg_put" },
	{ 0x69acdf38, "memcpy" },
	{ 0xd0aeba07, "module_layout" },
};

MODULE_INFO(depends, "");


MODULE_INFO(srcversion, "FD7A01C8EAF61EA6E0B489A");
