// Agent Java de `cbom-trace` (Java 24+) : relève ce que Flight Recorder ne donne pas,
// la transformation complète d'un Cipher (mode) et la taille des clés générées.
// Compilé sur le poste au moment du traçage ; aucune bibliothèque externe.
// N'enregistre que des noms d'algorithmes, des tailles et la ligne appelante.
package cbom;

import java.io.FileOutputStream;
import java.io.IOException;
import java.lang.classfile.ClassFile;
import java.lang.classfile.ClassModel;
import java.lang.classfile.ClassTransform;
import java.lang.classfile.CodeBuilder;
import java.lang.classfile.CodeElement;
import java.lang.classfile.CodeTransform;
import java.lang.classfile.MethodModel;
import java.lang.constant.ClassDesc;
import java.lang.constant.ConstantDescs;
import java.lang.constant.MethodTypeDesc;
import java.lang.instrument.ClassFileTransformer;
import java.lang.instrument.Instrumentation;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.ProtectionDomain;
import java.util.HashSet;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;

public final class CbomAgent {
    private static final String OUTPUT = System.getenv("CBOM_TRACE_FILE");
    private static final Set<String> SEEN = new HashSet<>();
    private static final ThreadLocal<Boolean> BUSY = ThreadLocal.withInitial(() -> false);

    private CbomAgent() {
    }

    // ── points d'entrée appelés par le code injecté ─────────────────────────
    public static void cipher(String transformation) {
        record("Cipher", transformation, 0);
    }

    public static void keyPair(Object generator, int size) {
        record("KeyPairGenerator", ((KeyPairGenerator) generator).getAlgorithm(), size);
    }

    public static void secretKey(Object generator, int size) {
        record("KeyGenerator", ((KeyGenerator) generator).getAlgorithm(), size);
    }

    private static void record(String service, String algorithm, int size) {
        if (OUTPUT == null || algorithm == null || BUSY.get()) {
            return;
        }
        BUSY.set(true);
        try {
            StackWalker.getInstance().walk(frames -> frames
                    .filter(f -> !isLibrary(f.getClassName()))
                    .findFirst()
                    .map(f -> "{\"language\":\"Java\",\"api\":\"" + service + "\",\"service\":\"" + service
                            + "\",\"algorithm\":\"" + clean(algorithm) + "\",\"class\":\"" + clean(f.getClassName())
                            + "\",\"line\":" + f.getLineNumber() + (size > 0 ? ",\"key_size\":" + size : "") + "}"))
                    .ifPresent(CbomAgent::write);
        } catch (RuntimeException ignored) {
            // l'observation ne doit jamais casser le programme observé
        } finally {
            BUSY.set(false);
        }
    }

    private static boolean isLibrary(String name) {
        return name.startsWith("java.") || name.startsWith("javax.") || name.startsWith("sun.")
                || name.startsWith("jdk.") || name.startsWith("com.sun.") || name.startsWith("cbom.");
    }

    private static String clean(String value) {
        return value.replaceAll("[^A-Za-z0-9_./$+-]", "");
    }

    private static synchronized void write(String line) {
        if (!SEEN.add(line)) {
            return;
        }
        try (FileOutputStream out = new FileOutputStream(OUTPUT, true)) {
            out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
            // journal inaccessible : on n'interrompt pas le programme
        }
    }

    // ── instrumentation ─────────────────────────────────────────────────────
    public static void premain(String arguments, Instrumentation instrumentation) {
        try {
            instrumentation.addTransformer(new ClassFileTransformer() {
                @Override
                public byte[] transform(Module module, ClassLoader loader, String name, Class<?> redefined,
                        ProtectionDomain domain, byte[] bytes) {
                    return switch (name == null ? "" : name) {
                        case "javax/crypto/Cipher", "javax/crypto/KeyGenerator", "java/security/KeyPairGenerator" ->
                            instrument(name, bytes);
                        default -> null;
                    };
                }
            }, true);
            instrumentation.retransformClasses(Cipher.class, KeyGenerator.class, KeyPairGenerator.class);
        } catch (Exception | LinkageError error) {
            System.err.println("cbom-trace : agent Java inactif (" + error.getClass().getSimpleName() + ")");
        }
    }

    private static boolean matches(String owner, MethodModel method) {
        String name = method.methodName().stringValue();
        String type = method.methodType().stringValue();
        return switch (owner) {
            case "javax/crypto/Cipher" -> name.equals("getInstance") && type.startsWith("(Ljava/lang/String;");
            case "javax/crypto/KeyGenerator" -> name.equals("init") && type.equals("(I)V");
            default -> name.equals("initialize") && type.equals("(I)V");
        };
    }

    private static byte[] instrument(String owner, byte[] bytes) {
        ClassFile classFile = ClassFile.of();
        ClassModel model = classFile.parse(bytes);
        ClassDesc agent = ClassDesc.of("cbom.CbomAgent");
        CodeTransform inject = new CodeTransform() {
            @Override
            public void atStart(CodeBuilder code) {
                if (owner.equals("javax/crypto/Cipher")) {
                    code.aload(0).invokestatic(agent, "cipher",
                            MethodTypeDesc.of(ConstantDescs.CD_void, ConstantDescs.CD_String));
                } else {
                    String hook = owner.endsWith("KeyGenerator") ? "secretKey" : "keyPair";
                    code.aload(0).iload(1).invokestatic(agent, hook, MethodTypeDesc.of(
                            ConstantDescs.CD_void, ConstantDescs.CD_Object, ConstantDescs.CD_int));
                }
            }

            @Override
            public void accept(CodeBuilder code, CodeElement element) {
                code.with(element);
            }
        };
        return classFile.transformClass(model,
                ClassTransform.transformingMethodBodies(method -> matches(owner, method), inject));
    }
}
