package com.lib;

import java.util.function.Supplier;

// The library's package gives access to its interfaces.
public class App {
	static { Api.mainInit(); }

	public static void main(String[] args) {
		Runnable lambda = () -> Api.lambda();
		Runnable reference = Api::reference;
		Supplier<Object> constructor = Referenced::new;
		new Created();
		Called.run();
		int read = Read.value;
		Written.value = 1;
		int inherited = Child.value;
		Object array = new Element[1];
		new Greeter().hello();
		new BodyA().start();
	}
}

class Referenced { Referenced() { Api.constructor(); } }

class Created { static { Api.created(); } }

class Called { static { Api.called(); } static void run() {} }

class Read { static int value; static { Api.read(); } }

class Written { static int value; static { Api.written(); } }

class Parent { static int value; static { Api.parent(); } }

class Child extends Parent { static { Api.child(); } }

class Element { static { Api.array(); } }

interface WithBody { Object FIELD = init(); static Object init() { Api.withBody(); return null; } default void body() {} }

interface WithoutBody { Object FIELD = init(); static Object init() { Api.withoutBody(); return null; } }

class Greeter implements Base, Mid, WithBody, WithoutBody {}

class BodyA {
	Runnable start() { return () -> { hashCode(); Api.bodyA(); }; }
}

class BodyB extends BodyA {
	Runnable start(int unused) { return () -> { hashCode(); Api.bodyB(); }; }
}
