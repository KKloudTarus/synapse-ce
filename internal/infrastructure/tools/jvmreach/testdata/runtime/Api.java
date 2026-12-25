package com.lib;

public class Api {
	public static void lambda() {}
	public static void reference() {}
	public static void constructor() {}
	public static void created() {}
	public static void called() {}
	public static void read() {}
	public static void written() {}
	public static void parent() {}
	public static void child() {}
	public static void array() {}
	public static void withBody() {}
	public static void withoutBody() {}
	public static void mainInit() {}
	public static void inherited() {}
	public static void overridden() {}
	public static void bodyA() {}
	public static void bodyB() {}
}

interface Base {
	default void hello() { Api.overridden(); }
}

interface Mid extends Base {
	default void hello() { Api.inherited(); }
}
