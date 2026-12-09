require(ok, label) = if(!ok, error(label))

checkprime(prefix, label, value) = {
  my(path = Str("certificates/", prefix, "-", label, ".gp"), cert = read(path));
  require(cert[1][1] == value, Str(path, ": wrong subject"));
  require(primecertisvalid(cert), Str(path, ": invalid ECPP certificate"));
  print(path, " verified");
}

\\ Each prime-power divisor of modulus-1 occurs in the order of gen if the
\\ corresponding exponent test succeeds. Record the unresolved cofactor explicitly.
checkgenerator(modulus, gen, primes, remaining = 1) = {
  my(unchecked = modulus-1);
  require(0 < gen && gen < modulus, "generator outside the field");
  for(i = 1, #primes,
    my(q = primes[i], e = valuation(unchecked,q));
    require(e > 0 && isprime(q), "invalid order factor");
    require(Mod(gen,modulus)^((modulus-1)/q) != 1, Str("generator fails order witness ",q));
    unchecked /= q^e);
  require(unchecked == remaining, "incorrect remaining cofactor");
  if(remaining == 1, print("Full multiplicative order verified for ", gen),
    print("Generator ", gen, ": unverified order at cofactor ", remaining));
}

checkcurve(prefix, p, n, b, gx, gy, beta, lambda, base_gen, scalar_gen) = {
  my(m = (2 * (p + 1) - n) / 3, E = ellinit([0,b],p), T = ellinit([0,-b],p), G = [gx,gy]);
  checkprime(prefix, "p", p);
  checkprime(prefix, "n", n);
  checkprime(prefix, "m", m);
  require(ellisoncurve(E,G) && ellmul(E,G,n) == [0], "generator has wrong order");
  require(ellcard(E) == n && ellcard(T) == 3*m, "wrong curve or twist cardinality");
  require(ellmul(E,G,lambda) == [Mod(beta,p)*gx,Mod(gy,p)], "wrong GLV pairing");
  if(prefix == "secp384k1",
    checkgenerator(p, base_gen, [2,3,1698947,4555634093595454475581,152388004089751583911062079,
      5567851430633590614576349822940591969036968116228828555816511]);
    checkgenerator(n, scalar_gen, [2,3,5,19,15013,22720843,13349669693,26979815348047,
      409880101000231457,1372730319926210189441285919238609699731043418980984080907091]),
  if(prefix == "secp512k1",
    checkgenerator(p, base_gen, [2,3,5,7,1663,8326657],
      512310257505330362146964330068013835220144787960624106697680548218962015808703541126084972719765038692978459253307573229417822566462863425667);
    checkgenerator(n, scalar_gen, [2,3,7,13],
      2046368731676220558543044108395275660482198690566604605879664445012479247569189200819172645905483177716013586037846937676667906701777070098069770962011),
  if(prefix == "384",
    checkgenerator(p, base_gen, [2,3,41,181,18987405333931,
      46605699581070102017260775026899691269727744758725336272871155444116569189167529743286196878581291]);
    checkgenerator(n, scalar_gen, [2,3,167,41659816547,183754352803275497638628622673,
      642104387956438100322252792068265028447413169676402686388923165947313961]),
    require(prefix == "512", "unsupported curve");
    checkgenerator(n, scalar_gen, [2,3,7,23,78250720033,5587858183433,10707210077374529,
      505473322509574649,72408133635466798205559876198928216986139913279684864301729664027577323719760735064228930777]);
    checkgenerator(p, base_gen, [2,3,7,23,280979,1503461],
      1216888704676324488297693724588221161670122928909759233099544630149939589358411713909549505703201671460395635161710853826289688329063736719))));
}
