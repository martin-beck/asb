// Pi distinguishes an absent `details` key from an own `details: undefined`
// property. JSON sidecars cannot represent the latter directly, so retain an
// adapter-private shape marker without changing the live record result.
const SHAPE = 'asb-pi-native-result-v1';

function plainObject(value) {
  return value && Object.getPrototypeOf(value) === Object.prototype;
}

export function encodePiNativeResult(result) {
  if (plainObject(result) && Array.isArray(result.content) &&
      (!Object.hasOwn(result, 'details') || result.details === undefined)) {
    const detailsUndefined = Object.hasOwn(result, 'details');
    const { details: _details, ...value } = result;
    return { asb_pi_native_result_shape: SHAPE, details_undefined: detailsUndefined, value };
  }
  return result;
}

export function decodePiNativeResult(result) {
  if (plainObject(result) && Object.keys(result).length === 3 &&
      result.asb_pi_native_result_shape === SHAPE &&
      typeof result.details_undefined === 'boolean' && plainObject(result.value) &&
      Array.isArray(result.value.content) && !Object.hasOwn(result.value, 'details')) {
    return result.details_undefined ? { ...result.value, details: undefined } : result.value;
  }
  if (plainObject(result) && Array.isArray(result.content) && !Object.hasOwn(result, 'details')) {
    throw new Error('Pi native replay recording predates exact result-shape encoding; record a fresh cassette');
  }
  return result;
}
